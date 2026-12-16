// Optimus – Supabase Edge Function «lernplan-push» (Deno 2, nur Web-Standard-APIs: fetch, WebCrypto)
// Mitteilungen: 07:45 Tagesüberblick (mit Wetter, Schlaf, Prüfungshinweisen), 18:00 offene Punkte, 21:00 Überblick morgen,
//   Sonntag 19:00 Wochenrückblick, dazu Erinnerungen vor Terminen und zu Aufgaben mit Uhrzeit. Aufruf alle 5 Min per pg_cron.
// Persönlicher Schlüssel (?…=<user_id>.<HMAC>) für iOS-Kurzbefehle:
//   ?sperre=      App-Sperre («frei» / «Noch N offen: …»)
//   ?training=    Watch-Training (ev=start|ende|von|bis|kcal)
//   ?eingang=     Notiz per Siri oder Teilen-Menü (&text=… oder POST-Text)
//   ?kalender=    iPhone-Kalender automatisch übertragen (POST-Text: Titel | Start | Ende | Ganztägig | Ort)
//   ?morgen=      «Guten Morgen»: Schlafdaten (POST-Text: Start | Ende | Wert) → gesprochenes Briefing
//   ?frage=       Frage an die KI (&text=…), Antwort als Text; Änderungen landen im Eingang
//   ?widget=      Kurzstatus als JSON für das Scriptable-Widget
// App (angemeldet, Bearer): action test | sperre-link | training | joker | status | eingang-holen | kalender-holen | frage
// Wichtig: «Verify JWT» für diese Funktion ausschalten; die Funktion prüft selbst.
// KI (optional): Secret GEMINI_API_KEY (Google AI Studio). Chat: GEMINI_MODEL_CHAT (Standard gemini-3.8-flash),
//   bei Zeitüberschreitung oder leerem Kontingent automatisch GEMINI_MODEL (Siri und Rückfall, Standard gemini-3.5-flash-lite).
//   oder ANTHROPIC_API_KEY (Claude, Modell über ANTHROPIC_MODEL, Standard claude-haiku-5-5).
//   Sind beide gesetzt, gilt Gemini, ausser KI_ANBIETER=claude.

const TZ = "Europe/Zurich";
const SLOTS = [
  { art: "morgen", von: "07:45", bis: "08:15" },
  { art: "offen", von: "18:00", bis: "18:30" },
  { art: "abend", von: "21:00", bis: "21:30" },
  { art: "woche", von: "19:00", bis: "19:30", wd: 0 },
];
const WD = ["So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"];
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info, x-cron-token",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Max-Age": "86400",
};

const env = (k) => (globalThis.Deno ? Deno.env.get(k) : undefined);
const sbUrl = () => env("SUPABASE_URL");
function serviceKey() {
  const multi = env("SUPABASE_SECRET_KEYS");
  if (multi) {
    try { const j = JSON.parse(multi); const k = j.default || Object.values(j)[0]; if (k) return k; } catch (_) { /* weiter */ }
  }
  return env("SUPABASE_SERVICE_ROLE_KEY");
}
const keyHeaders = (k) => (k && k.startsWith("sb_") ? { apikey: k } : { apikey: k, Authorization: "Bearer " + k });
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, "Content-Type": "application/json" } });
const text = (t) => new Response(t, { status: 200, headers: { ...CORS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });

// ---------- Datenbank (PostgREST mit Service-Schlüssel, umgeht RLS) ----------
async function db(method, path, body, prefer) {
  const r = await fetch(`${sbUrl()}/rest/v1/${path}`, {
    method,
    headers: { ...keyHeaders(serviceKey()), "Content-Type": "application/json", ...(prefer ? { Prefer: prefer } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const t = await r.text();
  if (!r.ok) throw new Error(`DB ${r.status}: ${t}`);
  return t ? JSON.parse(t) : null;
}
async function cfg(k) {
  const r = await db("GET", `lernplan_push_config?k=eq.${encodeURIComponent(k)}&select=v`);
  return r && r[0] ? r[0].v : null;
}

// ---------- Hilfen ----------
const enc = new TextEncoder();
function b64u(buf) {
  const a = new Uint8Array(buf); let s = "";
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64u(str) {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}
function concat(...arrs) {
  const o = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0)); let p = 0;
  for (const a of arrs) { o.set(a, p); p += a.length; }
  return o;
}
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

// ---------- VAPID-Schlüssel (werden beim ersten Aufruf erzeugt und gespeichert) ----------
async function vapid() {
  let v = await cfg("vapid");
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const privateJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const publicKey = b64u(await crypto.subtle.exportKey("raw", kp.publicKey));
    await db("POST", "lernplan_push_config", { k: "vapid", v: JSON.stringify({ publicKey, privateJwk }) }, "resolution=ignore-duplicates,return=minimal");
    v = await cfg("vapid");
  }
  return JSON.parse(v);
}
export async function vapidAuth(endpoint, V, subject) {
  const aud = new URL(endpoint).origin;
  const head = b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject })));
  const key = await crypto.subtle.importKey("jwk", { ...V.privateJwk, key_ops: ["sign"] }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(head + "." + claims));
  return `vapid t=${head}.${claims}.${b64u(sig)}, k=${V.publicKey}`;
}

// ---------- Verschlüsselung nach RFC 8291 (aes128gcm) ----------
export async function encryptPayload(sub, text) {
  const uaPub = unb64u(sub.p256dh), auth = unb64u(sub.auth);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, as.privateKey, 256));
  const prkKey = await hmac(auth, ecdh);
  const ikm = await hmac(prkKey, concat(enc.encode("WebPush: info\0"), uaPub, asPub, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, concat(enc.encode("Content-Encoding: aes128gcm\0"), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, concat(enc.encode("Content-Encoding: nonce\0"), new Uint8Array([1])))).slice(0, 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(enc.encode(text), new Uint8Array([2]))));
  return concat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([asPub.length]), asPub, ct);
}
async function sendPush(sub, msg, V) {
  const body = await encryptPayload(sub, JSON.stringify(msg));
  const r = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "43200",
      Urgency: "normal",
      Authorization: await vapidAuth(sub.endpoint, V, sbUrl() || "https://supabase.co"),
    },
    body,
  });
  return r.status;
}
async function sendAll(list, msg, V) {
  const out = { gesendet: 0, fehler: [] };
  for (const s of list) {
    let st = 0;
    try { st = await sendPush(s, msg, V); } catch (e) { out.fehler.push(String(e && e.message || e)); continue; }
    if (st === 404 || st === 410) await db("DELETE", `lernplan_push_abos?endpoint=eq.${encodeURIComponent(s.endpoint)}`);
    if (st >= 200 && st < 300) out.gesendet++; else out.fehler.push(st);
  }
  return out;
}

// ---------- Inhalt der Mitteilungen ----------
export function zurich(nowIso) {
  const dt = nowIso ? new Date(nowIso) : new Date();
  const p = new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(dt);
  const g = (t) => p.find((x) => x.type === t).value;
  return { k: `${g("year")}-${g("month")}-${g("day")}`, hm: `${g("hour")}:${g("minute")}` };
}
const addKey = (k, n) => { const [y, m, d] = k.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d + n)).toISOString().slice(0, 10); };
const labelKey = (k) => { const [y, m, d] = k.split("-").map(Number); return `${WD[new Date(Date.UTC(y, m - 1, d)).getUTCDay()]} ${String(d).padStart(2, "0")}.${String(m).padStart(2, "0")}.${y}`; };
const privat = (x) => (x[2] ? x[2] + " " : "") + x[1];
const dayIdx = (k) => { const [y, m, d] = k.split("-").map(Number); return Math.round(Date.UTC(y, m - 1, d) / 864e5); };
const minsOf = (hm) => { const [h, m] = String(hm || "00:00").split(":").map(Number); return h * 60 + m; };
const absMin = (k, hm) => dayIdx(k) * 1440 + minsOf(hm);
const wdOf = (k) => { const [y, m, d] = k.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d)).getUTCDay(); };
const shortK = (k) => labelKey(k).slice(0, 9);
const okK = (v) => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ""));
const okHM = (v) => /^([01]\d|2[0-3]):[0-5]\d$/.test(String(v || ""));
const pad2 = (n) => String(n).padStart(2, "0");
const dauer = (min) => `${Math.floor(min / 60)} h ${pad2(min % 60)} min`;
const sprechZeit = (hm) => { const [h, m] = hm.split(":").map(Number); return m ? `${h} Uhr ${m}` : `${h} Uhr`; };
function fnv(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0).toString(36); }

// ---------- Kleiner Schlüssel-Wert-Speicher (lernplan_push_config, nur Service-Rolle) ----------
const KV = { eingang: (u) => "eingang:" + u, kalender: (u) => "kalender:" + u, schlaf: (u) => "schlaf:" + u };
async function kvGet(k) { const v = await cfg(k); try { return v ? JSON.parse(v) : null; } catch { return null; } }
async function kvSet(k, o) { await db("POST", "lernplan_push_config", { k, v: JSON.stringify(o) }, "resolution=merge-duplicates,return=minimal"); }

// ---------- Einstellungen, Termine, Aufgaben aus dem Abgleich ----------
export function settings(B) {
  const E = ((B && B.daten) || {}).einstellungen || {};
  const ort = E.ort && isFinite(+E.ort.lat) && isFinite(+E.ort.lon) ? { name: String(E.ort.name || "").slice(0, 60), lat: +E.ort.lat, lon: +E.ort.lon } : null;
  return { vorlauf: [0, 10, 15, 30, 60].includes(+E.vorlauf) ? +E.vorlauf : 30, ort, rueckblick: E.rueckblick !== false };
}
// Termine eines Tages: Kalender aus der App, automatisch übertragener iPhone-Kalender, Termine aus dem Eingang
export function eventsOn(B, AK, k, EG) {
  const D = (B && B.daten) || {}, out = [], seen = new Set();
  const add = (e, id) => {
    const sd = e.sd, ed = e.ed || e.sd;
    if (!okK(sd) || sd > k || ed < k) return;
    const key = String(e.t || "").toLowerCase() + "|" + sd + "|" + (e.st || "");
    if (seen.has(key)) return; seen.add(key);
    out.push({ id, t: e.t || "Ohne Titel", st: sd === k ? e.st || "" : "", et: sd === k ? e.et || "" : "", loc: e.loc || "", sd, ed });
  };
  const docs = D.kalender && typeof D.kalender === "object" ? Object.values(D.kalender) : null;
  if (docs) for (const d of docs) for (const e of (d && Array.isArray(d.ev) ? d.ev : [])) add(e, "c" + e.id + "_" + k.replace(/-/g, ""));
  else { const A = (D.agenda || {})[k] || {}; for (const x of A.p || []) add({ t: x[1], sd: k, st: x[2] || "" }, x[0]); }
  for (const e of (AK && Array.isArray(AK.ev) ? AK.ev : [])) add(e, "c" + e.id + "_" + k.replace(/-/g, ""));
  for (const e of (Array.isArray(EG) ? EG : [])) if (e.typ === "termin") add({ t: e.t, sd: e.k, st: e.st, et: e.et, loc: e.loc }, "n" + e.id);
  return out.sort((a, b) => (a.st < b.st ? -1 : a.st > b.st ? 1 : 0));
}
// Aufgaben aus der App und aus dem (noch nicht übernommenen) Eingang
export function tasksAll(B, EG) {
  const D = (B && B.daten) || {}, out = [];
  for (const t of Array.isArray(D.aufgaben) ? D.aufgaben : []) if (t && t.id && !t.erledigt) out.push({ id: t.id, t: String(t.t || ""), due: okK(t.due) ? t.due : "", zeit: okHM(t.zeit) ? t.zeit : "", notiz: String(t.notiz || "").slice(0, 200), rep: t.rep || "" });
  for (const e of Array.isArray(EG) ? EG : []) if (e.typ === "aufgabe") out.push({ id: "n" + e.id, t: e.t, due: okK(e.k) ? e.k : "", zeit: okHM(e.st) ? e.st : "", notiz: "Aus dem Eingang", rep: e.rep || "", neu: true });
  return out;
}
export function hinweise(B, k, tage = 7) {
  const out = [];
  for (const h of (((B && B.daten) || {}).hinweise) || []) {
    if (!h || !okK(h.k) || !h.ex) continue;
    const n = dayIdx(h.k) - dayIdx(k);
    if (n < 0 || n > tage) continue;
    out.push(`${h.t} ${n === 0 ? "heute" : n === 1 ? "morgen" : `in ${n} Tagen`}${h.offen ? ` · noch ${h.offen} ${h.offen === 1 ? "Punkt" : "Punkte"} offen` : ""}`);
  }
  return out;
}

// ---------- Wetter (Open-Meteo, ohne Schlüssel) ----------
const WMO = { 0: "klar", 1: "überwiegend klar", 2: "teilweise bewölkt", 3: "bedeckt", 45: "Nebel", 48: "Raureifnebel", 51: "leichter Niesel", 53: "Niesel", 55: "starker Niesel", 56: "gefrierender Niesel", 57: "gefrierender Niesel", 61: "leichter Regen", 63: "Regen", 65: "starker Regen", 66: "gefrierender Regen", 67: "gefrierender Regen", 71: "leichter Schneefall", 73: "Schneefall", 75: "starker Schneefall", 77: "Schneegriesel", 80: "leichte Regenschauer", 81: "Regenschauer", 82: "heftige Regenschauer", 85: "Schneeschauer", 86: "starke Schneeschauer", 95: "Gewitter", 96: "Gewitter mit Hagel", 99: "Gewitter mit Hagel" };
export async function wetter(ort, k) {
  if (!ort) return null;
  try {
    const u = `https://api.open-meteo.com/v1/forecast?latitude=${ort.lat}&longitude=${ort.lon}&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max&timezone=Europe%2FZurich&forecast_days=3`;
    const r = await fetch(u, { signal: AbortSignal.timeout(6000) });
    if (!r.ok) return null;
    const j = await r.json(), D = j.daily || {}, i = (D.time || []).indexOf(k);
    if (i < 0) return null;
    return { ort: ort.name, code: D.weather_code[i], max: Math.round(D.temperature_2m_max[i]), min: Math.round(D.temperature_2m_min[i]), regen: D.precipitation_probability_max ? D.precipitation_probability_max[i] : null };
  } catch { return null; }
}
const wetterText = (w) => `Wetter ${w.ort}: ${WMO[w.code] || "–"}, ${w.min}° bis ${w.max}°${w.regen != null ? `, Regen ${w.regen} %` : ""}`;

// ---------- Inhalt der Mitteilungen ----------
export function overview(B, k, when, X = {}) {
  const D = (B && B.daten) || {}, A = (D.agenda || {})[k] || {}, lines = [];
  if (X.wetter) lines.push(wetterText(X.wetter));
  if (X.schlaf) lines.push(`Schlaf: ${dauer(X.schlaf)}`);
  if (A.l && A.l.length) lines.push("Lernen: " + A.l.map((x) => x[1]).join(", "));
  const ev = eventsOn(B, X.AK, k, X.EG);
  if (ev.length) lines.push("Termine: " + ev.map((e) => (e.st ? e.st + " " : "") + e.t).join(", "));
  const tk = tasksAll(B, X.EG).filter((t) => t.due && (when === "Heute" ? t.due <= k : t.due === k));
  if (tk.length) lines.push("Aufgaben: " + tk.map((t) => (t.zeit ? t.zeit + " " : "") + t.t + (t.due < k ? " (überfällig)" : "")).join(", "));
  if (A.f) lines.push("Fitness: " + (A.f.m || "Training"));
  for (const h of hinweise(B, k)) lines.push(h);
  if (when === "Heute" && X.EG && X.EG.length) lines.push(`Eingang: ${X.EG.length} neue ${X.EG.length === 1 ? "Notiz" : "Notizen"}`);
  return { title: `${when}, ${labelKey(k)}`, body: lines.length ? lines.join("\n") : "Nichts geplant.", url: "./#heute", tag: `optimus-${when}-${k}` };
}
export function openToday(B, k, T, X = {}) {
  const D = (B && B.daten) || {}, A = (D.agenda || {})[k] || {}, done = D.abgehakt || {}, lines = [];
  const l = (A.l || []).filter((x) => !done[x[0]]);
  if (l.length) lines.push("Lernen: " + l.map((x) => x[1]).join(", "));
  const p = eventsOn(B, X.AK, k, X.EG).filter((e) => !done[e.id]);
  if (p.length) lines.push("Termine: " + p.map((e) => (e.st ? e.st + " " : "") + e.t).join(", "));
  const tk = tasksAll(B, X.EG).filter((t) => t.due && t.due <= k);
  if (tk.length) lines.push("Aufgaben: " + tk.map((t) => t.t).join(", "));
  if (A.f && T) {
    if (!(T.tage || {})[k]) lines.push(`Fitness: ${A.f.m || "Training"} (${fitGrund(T, k)})`);
  } else if (A.f) {
    const log = ((D.fitness || {}).log || {})[k] || {};
    let plan = 0, dn = 0;
    for (const [id, sets] of A.f.ex || []) { plan += sets; dn += Math.min(sets, (log[id] || []).filter((s) => s && s.d).length); }
    if (dn < plan) lines.push(`Fitness: ${A.f.m || "Training"} (${dn}/${plan} Sätze)`);
  }
  if (!lines.length) return null;
  return { title: "Noch offen heute", body: lines.join("\n"), url: "./#heute", tag: `optimus-offen-${k}` };
}
// Wochenrückblick am Sonntagabend (Woche Mo–So)
export function wochenRueckblick(B, T, k) {
  const D = (B && B.daten) || {}, done = D.abgehakt || {}, mon = weekKey(k);
  let ln = 0, lx = 0;
  for (let i = 0; i < 7; i++) for (const [id] of (((D.agenda || {})[addKey(mon, i)] || {}).l || [])) { ln++; if (done[id]) lx++; }
  let tx = 0;
  for (const t of Array.isArray(D.aufgaben) ? D.aufgaben : []) {
    for (const d of Array.isArray(t.log) ? t.log : []) if (d >= mon && d <= k) tx++;
    if (t.erledigt && t.doneAt && zurich(new Date(t.doneAt).toISOString()).k >= mon) tx++;
  }
  const tr = Object.keys((T && T.tage) || {}).filter((d) => d >= mon && d <= k).length;
  const lines = [];
  if (ln) lines.push(`Lernen: ${lx}/${ln} erledigt (${Math.round((lx / ln) * 100)} %)`);
  if (tx) lines.push(`Aufgaben: ${tx} erledigt`);
  if (T) lines.push(`Training: ${tr} ${tr === 1 ? "Tag" : "Tage"}`);
  const G = gewicht(B), wNeu = G.log.filter(([d]) => d >= addKey(k, -6) && d <= k).pop();
  if (wNeu) {
    const vor = G.log.filter(([d]) => d < wNeu[0] && d <= addKey(wNeu[0], -4)).pop();
    lines.push(`Gewicht: ${kgTxt(wNeu[1])}${vor ? ` (${kgDelta(wNeu[1] - vor[1])} seit ${shortK(vor[0])})` : ""}${G.ziel ? `, noch ${kgTxt(Math.abs(G.ziel - wNeu[1]))} bis zum Ziel` : ""}`);
  }
  for (const h of hinweise(B, addKey(k, 1), 7)) lines.push("Nächste Woche: " + h);
  const off = [];
  for (let i = -7; i < 0; i++) for (const [id, t] of (((D.agenda || {})[addKey(k, i)] || {}).l || [])) if (!done[id]) off.push(t);
  if (off.length) lines.push(`Noch offen: ${off.length} ${off.length === 1 ? "Punkt" : "Punkte"} (z. B. ${off.slice(0, 2).join(", ")})`);
  return { title: `Wochenrückblick KW ${isoWeekK(k)}`, body: lines.length ? lines.join("\n") : "Diese Woche war nichts geplant.", url: "./#heute", tag: `optimus-woche-${k}` };
}
const isoWeekK = (k) => { const [y, m, d] = k.split("-").map(Number); const t = new Date(Date.UTC(y, m - 1, d)); t.setUTCDate(t.getUTCDate() - ((t.getUTCDay() + 6) % 7) + 3); const fy = new Date(Date.UTC(t.getUTCFullYear(), 0, 4)); return 1 + Math.round(((t - fy) / 864e5 - 3 + ((fy.getUTCDay() + 6) % 7)) / 7); };
// Körpergewicht aus der Fitness-Seite (wöchentliches Wiegen)
export function gewicht(B) {
  const G = ((((B && B.daten) || {}).fitness) || {}).gewicht || {};
  const log = Object.entries(G.log && typeof G.log === "object" ? G.log : {}).filter(([k, v]) => okK(k) && isFinite(+v) && +v > 0).map(([k, v]) => [k, +v]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  return { log, ziel: isFinite(+G.ziel) && +G.ziel > 0 ? +G.ziel : null, tag: Number.isInteger(+G.tag) && +G.tag >= 0 && +G.tag <= 6 ? +G.tag : 1, zeit: okHM(G.zeit) ? G.zeit : "07:30", erinnern: G.erinnern !== false };
}
const kgTxt = (n) => (Math.round(n * 10) / 10).toFixed(1) + " kg";
const kgDelta = (n) => (n > 0 ? "+" : n < 0 ? "−" : "±") + (Math.abs(Math.round(n * 10) / 10)).toFixed(1) + " kg";
// Erinnerungen, die genau jetzt fällig sind (Fenster 15 Min, damit kein Aufruf verpasst wird)
export function reminders(B, AK, EG, now) {
  const st = settings(B), done = ((B && B.daten) || {}).abgehakt || {}, out = [], nowA = absMin(now.k, now.hm);
  for (const k of [now.k, addKey(now.k, 1)]) {
    if (st.vorlauf > 0) for (const e of eventsOn(B, AK, k, EG)) {
      if (!e.st || done[e.id]) continue;
      const evA = absMin(k, e.st), remA = evA - st.vorlauf;
      if (nowA >= remA && nowA < remA + 15 && nowA < evA) out.push({ key: "r:" + fnv(k + e.st + e.t), tag: k, msg: { title: `In ${evA - nowA} Min: ${e.t}`, body: `${e.st}${e.et ? "–" + e.et : ""}${e.loc ? " · " + e.loc : ""}`, url: "./#kalender", tag: "erinnerung-" + fnv(e.id) } });
    }
    for (const t of tasksAll(B, EG)) {
      if (!t.zeit || t.due !== k) continue;
      const a = absMin(k, t.zeit);
      if (nowA >= a && nowA < a + 15) out.push({ key: "a:" + fnv(t.id + k + t.zeit), tag: k, msg: { title: `Jetzt: ${t.t}`, body: t.notiz || "Aufgabe aus Optimus", url: "./#aufgaben", tag: "aufgabe-" + fnv(t.id) } });
    }
  }
  // Wiegetag: nur wenn in den letzten 3 Tagen nichts eingetragen wurde
  const G = gewicht(B);
  if (G.erinnern && (G.log.length || G.ziel) && wdOf(now.k) === G.tag && !G.log.some(([d]) => d >= addKey(now.k, -2) && d <= now.k)) {
    const a = absMin(now.k, G.zeit), last = G.log[G.log.length - 1];
    if (nowA >= a && nowA < a + 15) out.push({ key: "w:" + now.k, tag: now.k, msg: { title: "Wiegetag", body: `Kurz auf die Waage und in Optimus eintragen.${last ? ` Zuletzt: ${kgTxt(last[1])} (${shortK(last[0])})` : ""}${G.ziel ? ` · Ziel ${kgTxt(G.ziel)}` : ""}`, url: "./#fortschritt", tag: "wiegen" } });
  }
  return out;
}
async function userData(uid) {
  const rows = await db("GET", `lernplan_daten?user_id=eq.${uid}&select=daten`);
  return rows && rows[0] ? rows[0].daten : null;
}
async function userCtx(uid) {
  const [B, AK, EG, T, S] = await Promise.all([userData(uid), kvGet(KV.kalender(uid)), kvGet(KV.eingang(uid)), trLoad(uid), kvGet(KV.schlaf(uid))]);
  return { B, AK, EG: Array.isArray(EG) ? EG : [], T, S };
}

// ---------- Abläufe ----------
async function claim(uid, art, tag) {
  const c = await db("POST", "lernplan_push_log", { user_id: uid, art, tag }, "resolution=ignore-duplicates,return=representation");
  return !!(c && c.length);
}
export async function runCron(nowIso) {
  const now = zurich(nowIso), wd = wdOf(now.k);
  const slot = SLOTS.find((s) => now.hm >= s.von && now.hm < s.bis && (s.wd === undefined || s.wd === wd));
  const abos = await db("GET", "lernplan_push_abos?select=endpoint,p256dh,auth,user_id");
  if (!abos.length) return { ok: true, now, slot: slot ? slot.art : null, res: [] };
  const V = await vapid(), res = [];
  for (const uid of [...new Set(abos.map((a) => a.user_id))]) {
    const mine = abos.filter((a) => a.user_id === uid);
    let X;
    try { X = await userCtx(uid); } catch (e) { res.push({ uid, fehler: String(e && e.message || e) }); continue; }
    for (const r of reminders(X.B, X.AK, X.EG, now)) {
      if (await claim(uid, r.key, r.tag)) res.push({ uid, erinnerung: r.msg.title, ...(await sendAll(mine, r.msg, V)) });
    }
    if (!slot) continue;
    if (slot.art === "woche" && !settings(X.B).rueckblick) continue;
    if (!(await claim(uid, slot.art, now.k))) { res.push({ uid, slot: slot.art, skip: "schon gesendet" }); continue; }
    let msg;
    if (slot.art === "offen") msg = openToday(X.B, now.k, X.T, X);
    else if (slot.art === "woche") msg = wochenRueckblick(X.B, X.T, now.k);
    else if (slot.art === "abend") msg = overview(X.B, addKey(now.k, 1), "Morgen", X);
    else {
      const w = await wetter(settings(X.B).ort, now.k);
      msg = overview(X.B, now.k, "Heute", { ...X, wetter: w, schlaf: X.S && X.S.k === now.k ? X.S.min : 0 });
      try { await db("DELETE", `lernplan_push_log?tag=lt.${addKey(now.k, -30)}`); } catch (_) { /* Aufräumen ist optional */ }
    }
    if (!msg) { res.push({ uid, slot: slot.art, skip: "nichts offen" }); continue; }
    res.push({ uid, slot: slot.art, ...(await sendAll(mine, msg, V)) });
  }
  return { ok: true, now, slot: slot ? slot.art : null, res };
}
async function runTest(uid) {
  const abos = await db("GET", `lernplan_push_abos?user_id=eq.${uid}&select=endpoint,p256dh,auth,user_id`);
  if (!abos.length) return { gesendet: 0, fehler: ["kein Gerät eingeschaltet"] };
  const X = await userCtx(uid), msg = overview(X.B, addKey(zurich().k, 1), "Morgen", X);
  msg.title = "Test · " + msg.title;
  return await sendAll(abos, msg, await vapid());
}

// ---------- Text erkennen (wie die Schnelleingabe in der App) ----------
const WDN = { sonntag: 0, montag: 1, dienstag: 2, mittwoch: 3, donnerstag: 4, freitag: 5, samstag: 6 };
const MONN = { januar: 1, jan: 1, februar: 2, feb: 2, "märz": 3, maerz: 3, "mär": 3, april: 4, apr: 4, mai: 5, juni: 6, jun: 6, juli: 7, jul: 7, august: 8, aug: 8, september: 9, sept: 9, sep: 9, oktober: 10, okt: 10, november: 11, nov: 11, dezember: 12, dez: 12 };
const keyUTC = (d) => d.toISOString().slice(0, 10);
const mkKey = (y, m, d) => { const t = new Date(Date.UTC(y, m - 1, d)); return t.getUTCMonth() === m - 1 && t.getUTCDate() === d ? keyUTC(t) : ""; };
export function parseQuick(raw, TK) {
  let s = " " + String(raw || "").replace(/\s+/g, " ") + " ", k = "", st = "", et = "", loc = "", rep = "";
  const hits = [];
  const cut = (re) => { const m = s.match(re); if (m) s = s.slice(0, m.index) + " " + s.slice(m.index + m[0].length); return m; };
  let m = cut(/\s@\s*([^@]+?)\s*$/); if (m) { loc = m[1].trim(); hits.push("loc"); }
  if (cut(/\s(?:täglich|jeden tag)(?=\s)/i)) rep = "d";
  else if (cut(/\s(?:werktags|jeden werktag)(?=\s)/i)) rep = "wd";
  else if (cut(/\s(?:wöchentlich|jede woche)(?=\s)/i)) rep = "w";
  else if (cut(/\s(?:monatlich|jeden monat)(?=\s)/i)) rep = "m";
  else if (cut(/\s(?:jährlich|jedes jahr)(?=\s)/i)) rep = "y";
  else if ((m = cut(/\sjeden\s+(sonntag|montag|dienstag|mittwoch|donnerstag|freitag|samstag)(?=\s)/i))) { rep = "w"; s = s + " " + m[1] + " "; }
  if ((m = cut(/\s(jeden|am)\s+(\d{1,2})\.(?=\s)/i)) && +m[2] >= 1 && +m[2] <= 31) {
    if (/jeden/i.test(m[1])) rep = "m";
    const [y, mo] = TK.split("-").map(Number), dd = +m[2];
    let c = "", yy = y, mm = mo;
    for (let i = 0; i < 13 && !c; i++) { const t = mkKey(yy, mm, dd); if (t && t >= TK) c = t; mm++; if (mm > 12) { mm = 1; yy++; } }
    k = c;
  }
  if (rep) hits.push("rep");
  const T = "(\\d{1,2})(?:[:.](\\d{2}))?", s0 = s;
  m = cut(new RegExp(`\\s(?:von\\s+|um\\s+|ab\\s+)?${T}\\s*(?:–|-|bis)\\s*${T}\\s*(?:uhr)?(?=\\s)`, "i"));
  if (m && (m[2] !== undefined || m[4] !== undefined || /uhr/i.test(m[0])) && +m[1] < 24 && +m[3] <= 24) { st = pad2(+m[1]) + ":" + (m[2] || "00"); et = pad2(+m[3]) + ":" + (m[4] || "00"); }
  else {
    if (m) s = s0;
    m = cut(/\s(?:um\s+|ab\s+)?(\d{1,2})[:.](\d{2})(?![.\d])\s*(?:uhr)?(?=\s)/i) || cut(/\s(?:um\s+|ab\s+)?(\d{1,2})\s*uhr(?=\s)/i) || cut(/\sum\s+(\d{1,2})(?=\s)/i);
    if (m && +m[1] < 24 && (m[2] === undefined || +m[2] < 60)) st = pad2(+m[1]) + ":" + (m[2] || "00");
  }
  if (st) hits.push("time");
  const [ty] = TK.split("-").map(Number);
  if (!k) {
    if (cut(/\s(?:am\s+)?übermorgen(?=\s)/i)) k = addKey(TK, 2);
    else if (cut(/\s(?:bis\s+|am\s+)?morgen(?=\s)/i)) k = addKey(TK, 1);
    else if (cut(/\s(?:bis\s+)?heute(?=\s)/i)) k = TK;
    else if ((m = cut(/\s(?:am\s+|bis\s+|nächsten\s+|nächste\s+|kommenden\s+)?(sonntag|montag|dienstag|mittwoch|donnerstag|freitag|samstag)(?=\s)/i))) { let n = (WDN[m[1].toLowerCase()] - wdOf(TK) + 7) % 7; if (n === 0) n = 7; k = addKey(TK, n); }
    else if ((m = cut(/\s(?:am\s+|bis\s+)?(\d{1,2})\.(\d{1,2})\.(\d{4}|\d{2})?(?=\s)/))) { let y = m[3] ? +m[3] : ty; if (y < 100) y += 2000; k = mkKey(y, +m[2], +m[1]); if (k && !m[3] && k < addKey(TK, -1)) k = mkKey(y + 1, +m[2], +m[1]); }
    else if ((m = cut(/\s(?:am\s+|bis\s+)?(\d{1,2})\.\s*(januar|jan|februar|feb|märz|maerz|mär|april|apr|mai|juni|jun|juli|jul|august|aug|september|sept|sep|oktober|okt|november|nov|dezember|dez)\.?(?:\s+(\d{4}))?(?=\s)/i))) { const mo = MONN[m[2].toLowerCase()]; const y = m[3] ? +m[3] : ty; k = mkKey(y, mo, +m[1]); if (k && !m[3] && k < addKey(TK, -1)) k = mkKey(y + 1, mo, +m[1]); }
  }
  if (k && !hits.includes("date")) hits.push("date");
  if (rep && !k) { k = TK; }
  const title = s.replace(/\s+/g, " ").replace(/\s(am|um|von|ab|bis)\s*$/i, "").replace(/^\s*(termin:?|aufgabe:?|notiz:?)\s+/i, "").trim();
  return { title: title || String(raw || "").trim(), k, st, et, loc, rep, hits };
}
function parseWhen(x) {
  x = String(x || "").trim(); if (!x) return null;
  let m = x.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{1,2}):(\d{2})(?::\d{2}(?:\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?)?$/i);
  if (m) {
    if (m[4] !== undefined && m[6]) { const d = new Date(`${m[1]}-${m[2]}-${m[3]}T${pad2(+m[4])}:${m[5]}:00${m[6].toUpperCase() === "Z" ? "Z" : m[6].length === 5 ? m[6].slice(0, 3) + ":" + m[6].slice(3) : m[6]}`); if (!isNaN(d)) { const z = zurich(d.toISOString()); return { k: z.k, t: z.hm }; } }
    const k = mkKey(+m[1], +m[2], +m[3]); return k ? { k, t: m[4] !== undefined ? pad2(+m[4]) + ":" + m[5] : "" } : null;
  }
  const tm = x.match(/(\d{1,2})[:.](\d{2})(?:\s*([AaPp])\.?[Mm]\.?)?\s*(?:Uhr)?\s*$/);
  let t = "";
  if (tm && /[,\s]|um|at/.test(x.slice(0, tm.index))) { let h = +tm[1]; if (tm[3]) { const pm = /p/i.test(tm[3]); if (h === 12) h = pm ? 12 : 0; else if (pm) h += 12; } if (h < 24 && +tm[2] < 60) t = pad2(h) + ":" + tm[2]; }
  let y, mo, da;
  if ((m = x.match(/^(\d{1,2})\.(\d{1,2})\.(\d{2}|\d{4})\b/))) { da = +m[1]; mo = +m[2]; y = +m[3]; }
  else if ((m = x.match(/^(\d{1,2})\.?\s*([A-Za-zÄäÖöÜü]{3,})\.?\s+(\d{4})/))) { da = +m[1]; mo = MONN[m[2].toLowerCase()] || MONN[m[2].slice(0, 3).toLowerCase()]; y = +m[3]; }
  else return null;
  if (!mo) return null; if (y < 100) y += 2000;
  const k = mkKey(y, mo, da); return k ? { k, t } : null;
}
// «Titel | Start | Ende | Ganztägig | Ort» pro Zeile (Kurzbefehl «Kalender automatisch»)
export function parseKalender(text, TK, bisK) {
  const out = []; let bad = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim(); if (!line) continue;
    let p = line.split("|").map((v) => v.trim());
    if (p.length < 2) { bad++; continue; }
    if (p.length > 5) p = [p.slice(0, p.length - 4).join(" | "), ...p.slice(p.length - 4)];
    const s = parseWhen(p[1]); if (!s) { bad++; continue; }
    const e = parseWhen(p[2]) || s, ad = /^(ja|yes|true|wahr|1)$/i.test(p[3] || "") || !s.t;
    let sd = s.k, st = s.t, ed = e.k, et = e.t;
    if (ad) { st = ""; et = ""; if (ed > sd && (!e.t || e.t === "00:00")) ed = addKey(ed, -1); if (ed < sd) ed = sd; }
    else { if (ed > sd && et === "00:00") { ed = addKey(ed, -1); et = "24:00"; } if (ed < sd || (ed === sd && et && et < st)) { ed = sd; et = ""; } }
    if (ed < addKey(TK, -1) || sd > bisK) continue;
    const t = (p[0] || "").slice(0, 200) || "Ohne Titel", loc = (p[4] || "").slice(0, 200);
    out.push({ id: "xa" + fnv(t + "|" + sd + "|" + st + "|" + ed), t, sd, st, ed, et, loc, uid: "" });
  }
  const seen = new Set();
  return { ev: out.filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true))), bad };
}
// Schlafdauer aus «Start | Ende | Wert» (Gesundheitsproben «Schlafanalyse»); überlappende Quellen werden vereinigt
export function schlafMinuten(text, nowIso) {
  const iv = [], now = Date.parse(nowIso || new Date().toISOString());
  const ms = (x) => { const d = Date.parse(String(x || "").trim()); if (!isNaN(d)) return d; const w = parseWhen(x); return w && w.t ? Date.parse(`${w.k}T${w.t}:00Z`) : NaN; };
  for (const line of String(text || "").split(/\r?\n/)) {
    const p = line.split("|").map((v) => v.trim()); if (p.length < 2) continue;
    const v = (p[2] || "").toLowerCase();
    if (/wach|awake|im bett|in bed|inbed/.test(v)) continue;
    if (v && !/schlaf|kern|tief|rem|asleep|core|deep|unspec/.test(v)) continue;
    const a = ms(p[0]), b = ms(p[1]);
    if (isNaN(a) || isNaN(b) || b <= a || b - a > 16 * 3600e3) continue;
    if (now - b > 22 * 3600e3 && !isNaN(Date.parse(p[1]))) continue;
    iv.push([a, b]);
  }
  iv.sort((x, y) => x[0] - y[0]);
  let tot = 0, cs = null, ce = null;
  for (const [a, b] of iv) { if (ce === null || a > ce) { if (ce !== null) tot += ce - cs; cs = a; ce = b; } else if (b > ce) ce = b; }
  if (ce !== null) tot += ce - cs;
  return Math.round(tot / 60000);
}

// ---------- Gesprochenes Morgen-Briefing ----------
export function briefingText(X, now, w, schlafMin) {
  const { B, AK, EG, T } = X, D = (B && B.daten) || {}, k = now.k, A = (D.agenda || {})[k] || {}, done = D.abgehakt || {}, p = [];
  const h = +now.hm.slice(0, 2);
  p.push(h < 11 ? "Guten Morgen." : h < 17 ? "Hallo." : "Guten Abend.");
  if (schlafMin > 0) p.push(`Du hast ${Math.floor(schlafMin / 60)} Stunden${schlafMin % 60 ? ` und ${schlafMin % 60} Minuten` : ""} geschlafen.`);
  if (w) p.push(`In ${w.ort} ${WMO[w.code] || "unbekanntes Wetter"}, ${w.min} bis ${w.max} Grad${w.regen != null && w.regen >= 30 ? `, Regenrisiko ${w.regen} Prozent` : ""}.`);
  const l = (A.l || []).filter((x) => !done[x[0]]);
  if (l.length) p.push(`Zum Lernen: ${l.slice(0, 4).map((x) => x[1]).join(", ")}${l.length > 4 ? ` und ${l.length - 4} weitere` : ""}.`);
  const ev = eventsOn(B, AK, k, EG).filter((e) => !done[e.id]);
  if (ev.length) p.push(`Termine: ${ev.slice(0, 4).map((e) => (e.st ? `um ${sprechZeit(e.st)} ` : "") + e.t).join(", ")}.`);
  const tk = tasksAll(B, EG).filter((t) => t.due && t.due <= k);
  if (tk.length) p.push(`Aufgaben: ${tk.slice(0, 4).map((t) => t.t).join(", ")}.`);
  if (A.f) p.push(`Training: ${A.f.m || "Training"}${T && T.tage && T.tage[k] ? ", schon erledigt" : ""}.`);
  for (const x of hinweise(B, k, 7)) p.push(x.replace(" · ", ", ") + ".");
  if (!l.length && !ev.length && !tk.length && !A.f) p.push("Heute ist nichts geplant.");
  return p.join(" ");
}

// ---------- KI: Fragen in normaler Sprache (Gemini API oder Claude API) ----------
export function kiAnbieter() {
  const g = env("GEMINI_API_KEY"), a = env("ANTHROPIC_API_KEY"), w = String(env("KI_ANBIETER") || "").trim().toLowerCase();
  if (g && !(w === "claude" && a)) return { name: "gemini", key: g, modell: String(env("GEMINI_MODEL_CHAT") || "").trim() || "gemini-3.8-flash", schnell: String(env("GEMINI_MODEL") || "").trim() || "gemini-3.5-flash-lite" };
  if (a) return { name: "claude", key: a, modell: env("ANTHROPIC_MODEL") || "claude-haiku-5-5", schnell: env("ANTHROPIC_MODEL") || "claude-haiku-5-5" };
  return null;
}
const REP = { keine: "", "täglich": "d", werktags: "wd", "wöchentlich": "w", monatlich: "m", "jährlich": "y" };
const KI_TOOLS = [
  { name: "aufgabe_anlegen", description: "Neue Aufgabe anlegen (Erledigung, Erinnerung, To-do).", input_schema: { type: "object", properties: { titel: { type: "string" }, datum: { type: "string", description: "YYYY-MM-DD; leer lassen, wenn kein Datum genannt ist" }, zeit: { type: "string", description: "HH:MM, nur wenn eine Uhrzeit genannt ist" }, wiederholung: { type: "string", enum: Object.keys(REP) } }, required: ["titel"] } },
  { name: "termin_anlegen", description: "Neuen Termin im privaten Kalender anlegen.", input_schema: { type: "object", properties: { titel: { type: "string" }, datum: { type: "string", description: "YYYY-MM-DD" }, beginn: { type: "string", description: "HH:MM, leer = ganztägig" }, ende: { type: "string", description: "HH:MM" }, ort: { type: "string" } }, required: ["titel", "datum"] } },
  { name: "verschieben", description: "Lernpunkt oder Aufgabe auf ein anderes Datum verschieben oder vorziehen. Für mehrere Punkte das Werkzeug mehrmals aufrufen. Nur IDs aus den eckigen Klammern im Kontext. Lernpunkte nur innerhalb ihrer Lernphase.", input_schema: { type: "object", properties: { id: { type: "string" }, datum: { type: "string", description: "YYYY-MM-DD" } }, required: ["id", "datum"] } },
  { name: "erledigt", description: "Lernpunkt oder Aufgabe als erledigt markieren. Nur IDs aus den eckigen Klammern im Kontext.", input_schema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] } },
];
const okId = (v) => /^[a-z][a-z0-9_]{3,40}$/.test(String(v || ""));
export function normAktion(name, i) {
  i = i || {};
  const t = String(i.titel || "").trim().slice(0, 120);
  if (name === "aufgabe_anlegen" && t) return { typ: "aufgabe", titel: t, datum: okK(i.datum) ? i.datum : "", zeit: okHM(i.zeit) ? i.zeit : "", rep: REP[i.wiederholung] || "" };
  if (name === "termin_anlegen" && t && okK(i.datum)) return { typ: "termin", titel: t, datum: i.datum, beginn: okHM(i.beginn) ? i.beginn : "", ende: okHM(i.beginn) && okHM(i.ende) && i.ende > i.beginn ? i.ende : "", ort: String(i.ort || "").slice(0, 120) };
  if (name === "verschieben" && okId(i.id) && okK(i.datum)) return { typ: "verschieben", id: i.id, datum: i.datum };
  if (name === "erledigt" && okId(i.id)) return { typ: "erledigt", id: i.id };
  return null;
}
export function kiKontext(X, now) {
  const { B, AK, EG, T, S } = X, D = (B && B.daten) || {}, done = D.abgehakt || {}, out = [];
  out.push(`Jetzt: ${labelKey(now.k)}, ${now.hm} Uhr (Europe/Zurich).`);
  const inT = (k) => { const n = dayIdx(k) - dayIdx(now.k); return n === 0 ? "heute" : n === 1 ? "morgen" : n > 0 ? `in ${n} Tagen` : `vor ${-n} Tagen`; };
  const plaene = (Array.isArray(D.plaene) ? D.plaene : []).filter((p) => p && okK(p.von) && okK(p.bis) && p.bis >= now.k).sort((a, b) => (a.von < b.von ? -1 : 1)).slice(0, 2);
  for (const p of plaene) {
    const sp = p.sp && typeof p.sp === "object" ? p.sp : {}, ks = (t) => Object.keys(sp).filter((k) => okK(k) && sp[k] === t && k >= now.k).sort();
    const frei = ks("frei"), puf = ks("puffer");
    out.push(`\nLernphase «${String(p.name || "Lernphase")}»: ${labelKey(p.von)} bis ${labelKey(p.bis)}${p.von > now.k ? " (beginnt noch)" : ""}.${frei.length ? " Freie Tage: " + frei.map(labelKey).join(", ") + "." : ""}${puf.length ? " Puffertage: " + puf.map(labelKey).join(", ") + "." : ""}${p.anki && okK(p.anki.ab) ? ` Täglich «${p.anki.t || "Ankis repetieren"}» ab ${labelKey(p.anki.ab)}.` : ""}`);
    const items = (Array.isArray(p.items) ? p.items : []).filter((i) => i && okK(i.key) && i.id).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const fids = new Set((p.faecher || []).map((f) => f.id));
    for (const f of [...(p.faecher || []), { id: "ot", name: "Sonstiges" }]) {
      const its = items.filter((i) => (fids.has(i.s) ? i.s : "ot") === f.id);
      if (!its.length) continue;
      const lern = its.filter((i) => i.kind !== "ex" && i.kind !== "dl"), offen = lern.filter((i) => !done[i.id]), parts = [];
      for (const e of its.filter((i) => i.kind === "ex")) parts.push(`Prüfung «${e.t}» am ${labelKey(e.key)} (${inT(e.key)})`);
      for (const e of its.filter((i) => i.kind === "dl")) parts.push(`Abgabe «${e.t}» am ${labelKey(e.key)} (${inT(e.key)})${done[e.id] ? ", erledigt" : ""} [${e.id}]`);
      parts.push(`${lern.length - offen.length} von ${lern.length} Lernpunkten erledigt`);
      if (offen.length) parts.push("noch offen: " + offen.map((i) => `${shortK(i.key)} ${i.t} [${i.id}]${i.key < now.k ? " (überfällig)" : i.key === now.k ? " (heute)" : ""}`).join("; "));
      out.push(`- Fach ${f.name}: ${parts.join(". ")}.`);
    }
  }
  out.push("\nNächste Tage:");
  const tasks = tasksAll(B, EG);
  for (let i = -1; i <= 14; i++) {
    const k = addKey(now.k, i), A = (D.agenda || {})[k] || {}, parts = [];
    if (A.l && A.l.length) parts.push("Lernen: " + A.l.map((x) => `${x[1]} [${x[0]}]${done[x[0]] ? " (erledigt)" : ""}`).join("; "));
    const ev = eventsOn(B, AK, k, EG);
    if (ev.length) parts.push("Termine: " + ev.map((e) => `${e.st ? e.st + (e.et ? "–" + e.et : "") + " " : ""}${e.t}${e.loc ? " @ " + e.loc : ""}${done[e.id] ? " (erledigt)" : ""}`).join("; "));
    const tk = tasks.filter((t) => t.due === k);
    if (tk.length) parts.push("Aufgaben: " + tk.map((t) => `${t.zeit ? t.zeit + " " : ""}${t.t}${t.neu ? " (neu im Eingang)" : ` [${t.id}]`}`).join("; "));
    if (A.f) parts.push(`Training: ${A.f.m || "Training"}${T && T.tage && T.tage[k] ? " (erledigt)" : ""}`);
    if (parts.length) out.push(`${labelKey(k)}: ${parts.join(" | ")}`);
  }
  const od = tasks.filter((t) => t.due && t.due < addKey(now.k, -1));
  if (od.length) out.push("Überfällige Aufgaben: " + od.map((t) => `${t.t} (fällig ${shortK(t.due)}) [${t.id}]`).join("; "));
  const nd = tasks.filter((t) => !t.due);
  if (nd.length) out.push("Aufgaben ohne Datum: " + nd.map((t) => `${t.t}${t.neu ? "" : ` [${t.id}]`}`).join("; "));
  const olp = [];
  for (let i = -21; i < -1; i++) for (const [id, t] of (((D.agenda || {})[addKey(now.k, i)] || {}).l || [])) if (!done[id]) olp.push(`${t} [${id}]`);
  if (olp.length) out.push("Überfällige Lernpunkte: " + olp.join("; "));
  const hs = (D.hinweise || []).filter((h) => h && okK(h.k) && h.k >= now.k);
  if (hs.length) out.push("Prüfungen und Abgaben: " + hs.map((h) => `${h.t} am ${labelKey(h.k)}${h.offen ? `, noch ${h.offen} Lernpunkte offen` : ""}`).join("; "));
  if (S && S.k === now.k && S.min) out.push(`Schlaf letzte Nacht: ${dauer(S.min)}.`);
  const G = gewicht(B);
  if (G.log.length) { const l = G.log[G.log.length - 1], f = G.log[0]; out.push(`Körpergewicht: ${kgTxt(l[1])} am ${labelKey(l[0])}${G.log.length > 1 ? ` (${kgDelta(l[1] - f[1])} seit ${labelKey(f[0])})` : ""}${G.ziel ? `, Ziel ${kgTxt(G.ziel)}` : ""}. Wiegetag: ${["Sonntag", "Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag"][G.tag]}.`); }
  return out.join("\n");
}
function sauberVerlauf(v) {
  const out = [];
  for (const m of Array.isArray(v) ? v.slice(-8) : []) {
    const role = m && (m.role === "assistant" ? "assistant" : m.role === "user" ? "user" : null), c = m && String(m.content || "").slice(0, 2000);
    if (!role || !c) continue;
    if (out.length && out[out.length - 1].role === role) out[out.length - 1].content += "\n" + c; else out.push({ role, content: c });
  }
  while (out.length && out[0].role !== "user") out.shift();
  if (out.length && out[out.length - 1].role === "user") out.pop();
  return out;
}
// Gemini: Schema nur mit den Feldern, die functionDeclarations.parameters sicher kennt
const gSchema = (x) => {
  const o = {};
  if (x.type) o.type = x.type;
  if (x.description) o.description = x.description;
  if (Array.isArray(x.enum)) o.enum = x.enum;
  if (x.properties) { o.properties = {}; for (const k in x.properties) o.properties[k] = gSchema(x.properties[k]); }
  if (Array.isArray(x.required)) o.required = x.required;
  if (x.items) o.items = gSchema(x.items);
  return o;
};
const GEMINI_TOOLS = [{ functionDeclarations: KI_TOOLS.map((t) => ({ name: t.name, description: t.description, parameters: gSchema(t.input_schema) })) }];
const kiFehler = (A, status, msg, modell) => {
  const m = String(msg || "");
  if (A.name === "gemini") {
    if (status === 429) return "Das Gratis-Kontingent von Gemini ist im Moment aufgebraucht (pro Minute oder pro Tag). Das Tageskontingent startet um 09:00 neu.";
    if (status === 400 && /location is not supported/i.test(m)) return "Gemini ist vom Standort der Supabase-Funktion aus nicht verfügbar.";
    if (status === 400 && /api key not valid|API_KEY_INVALID/i.test(m)) return "Der Gemini-Schlüssel ist ungültig. In Supabase unter «Secrets» GEMINI_API_KEY prüfen.";
    if (status === 403) return "Gemini lehnt den Schlüssel ab (gesperrt oder für dieses Projekt nicht freigegeben).";
    if (status === 404) return `Das Gemini-Modell «${modell}» gibt es nicht (mehr). Secret ${modell === A.schnell ? "GEMINI_MODEL" : "GEMINI_MODEL_CHAT"} anpassen oder löschen.`;
  }
  return `Die KI meldet einen Fehler (${status})${m ? ": " + m.slice(0, 160) : ""}.`;
};
// Niedrigste Denkstufe je Modell: «minimal» können laut Google 3.5 Flash-Lite, 3.6 Flash und 3 Flash, sonst «low»
const denkStufe = (m) => (/flash-lite|3\.6-flash|^gemini-3-flash/.test(m) ? "minimal" : "low");
// Rückgabe: { text, aktionen } oder { fehler, retry } (retry: anderes Modell könnte helfen)
async function rufGemini(A, modell, system, verlauf, q, max) {
  const hist = sauberVerlauf(verlauf).map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] }));
  const body = (einfach) => ({
    systemInstruction: { parts: [{ text: system }] },
    // «einfach»: Verlauf als Text in einer Nachricht und ohne thinkingConfig (falls das Modell eines davon ablehnt)
    contents: einfach
      ? [{ role: "user", parts: [{ text: (hist.length ? "Bisheriger Verlauf:\n" + hist.map((h) => (h.role === "model" ? "Optimus: " : "Ich: ") + h.parts[0].text).join("\n") + "\n\nNeue Frage: " : "") + q }] }]
      : [...hist, { role: "user", parts: [{ text: q }] }],
    tools: GEMINI_TOOLS,
    toolConfig: { functionCallingConfig: { mode: "AUTO" } },
    generationConfig: einfach ? { maxOutputTokens: 4096 } : { maxOutputTokens: 4096, thinkingConfig: { thinkingLevel: denkStufe(modell) } },
  });
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modell)}:generateContent`;
  const t0 = Date.now();
  const call = async (b, ms) => {
    try { const r = await fetch(url, { method: "POST", headers: { "x-goog-api-key": A.key, "content-type": "application/json" }, body: JSON.stringify(b), signal: AbortSignal.timeout(ms) }); return { r, j: await r.json().catch(() => ({})) }; }
    catch (e) { return { zeit: Math.round((Date.now() - t0) / 1000) }; }
  };
  let x = await call(body(false), max);
  if (x.r && x.r.status === 400 && !/api key|location/i.test(String(x.j && x.j.error && x.j.error.message)) && Date.now() - t0 < max - 8000) x = await call(body(true), max - (Date.now() - t0));
  if (!x.r) return { fehler: `Gemini hat nach ${x.zeit} s nicht geantwortet (Modell ${modell}).`, retry: true, grund: "zu langsam" };
  const { r, j } = x;
  if (!r.ok) return { fehler: kiFehler(A, r.status, j && j.error && j.error.message, modell), retry: r.status === 429 || r.status === 404 || r.status >= 500, grund: r.status === 429 ? "Kontingent aufgebraucht" : r.status === 404 ? "Modell nicht gefunden" : "Fehler " + r.status };
  const c = (j.candidates || [])[0];
  if (!c) return { fehler: j.promptFeedback && j.promptFeedback.blockReason ? `Gemini hat die Frage blockiert (${j.promptFeedback.blockReason}).` : "Gemini hat keine Antwort geliefert." };
  const parts = (c.content && c.content.parts) || [];
  const text = parts.filter((p) => typeof p.text === "string" && !p.thought).map((p) => p.text).join("").trim();
  const aktionen = parts.filter((p) => p.functionCall).map((p) => normAktion(p.functionCall.name, p.functionCall.args)).filter(Boolean);
  if (!text && !aktionen.length && c.finishReason && c.finishReason !== "STOP") return { fehler: `Gemini hat abgebrochen (${c.finishReason}).`, retry: c.finishReason === "MAX_TOKENS", grund: "Antwort zu lang" };
  return { text, aktionen };
}
async function rufClaude(A, system, verlauf, q) {
  try {
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "x-api-key": A.key, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model: A.modell, max_tokens: 2048, system, tools: KI_TOOLS, messages: [...sauberVerlauf(verlauf), { role: "user", content: q }] }),
      signal: AbortSignal.timeout(28000),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return { fehler: kiFehler(A, r.status, j && j.error && j.error.message, A.modell) };
    const blocks = Array.isArray(j.content) ? j.content : [];
    return { text: blocks.filter((b) => b.type === "text").map((b) => b.text).join("\n").trim(), aktionen: blocks.filter((b) => b.type === "tool_use").map((b) => normAktion(b.name, b.input)).filter(Boolean) };
  } catch (e) { return { fehler: "Die KI antwortet nicht (Zeitüberschreitung oder keine Verbindung)." }; }
}
export function kiSystem(X, now, siri) {
  return `Du bist Optimus, der persönliche Sekretär und Lerncoach eines Studenten in der Schweiz. Antworte auf Deutsch mit Schweizer Rechtschreibung (immer «ss», nie «ß»). Datum wie «Fr 18.12.» oder TT.MM.JJJJ, Zeiten als HH:MM.
${siri ? "Die Antwort wird von Siri vorgelesen: höchstens drei Sätze, keine Listen, keine IDs, keine Sonderzeichen." : "Länge: so kurz wie möglich, so ausführlich wie nötig. Einfache Fragen in 1–3 Sätzen. Planungs-, Rechen- und «Was wäre wenn»-Fragen ausführlicher (bis etwa 8 Sätze), gern mit einer kurzen Liste aus Zeilen, die mit «- » beginnen. Das Wichtigste darfst du mit **…** hervorheben. Keine IDs im Text nennen."}

So arbeitest du:
- Beantworte auch Planungs-, Rechen- und «Was wäre wenn»-Fragen: zähle offene Lernpunkte, rechne Tage bis zu Prüfungen und Abgaben, berücksichtige Puffer- und freie Tage und mach konkrete Vorschläge mit Daten.
- Stütze dich auf die Daten und die Regeln unten. Erfinde keine Termine, Kapitel oder Zahlen. Fehlt etwas, sag kurz was fehlt, und beantworte den Rest trotzdem.
- Für Änderungen (Aufgabe oder Termin anlegen, verschieben oder vorziehen, als erledigt markieren) verwende die Werkzeuge, bei mehreren Punkten mehrmals. Verwende nur IDs aus eckigen Klammern. Der Nutzer bestätigt jede Änderung selbst; sag in einem Satz, was du vorschlägst.

So funktioniert Optimus:
- Jeder Lernpunkt gehört fest zu einem Tag. Optimus verschiebt nichts von selbst. Wer vorarbeitet, hakt Punkte eines späteren Tages schon früher ab (Ansicht «Lernen», Tag wählen). Dieser spätere Tag wird dadurch leichter oder frei; alle anderen Punkte bleiben an ihrem Tag.
- Soll der ganze restliche Plan nach vorne rücken, müssen die Punkte einzeln verschoben werden (Werkzeug «verschieben»). Verschieben geht nur innerhalb der Lernphase.
- Nicht erledigte Punkte vergangener Tage erscheinen als «Noch offen». Puffertage sind zum Nachholen da, freie Tage haben keinen Lernstoff.
- App-Sperre: Instagram, Snapchat, TikTok, YouTube und Netflix gehen erst auf, wenn alle Lernpunkte von heute (und an Trainingstagen das Training) erledigt sind. Vorgearbeitete Punkte späterer Tage zählen heute nicht dafür, machen aber jenen Tag schneller frei.
- Aufgaben haben ein Fälligkeitsdatum, optional Uhrzeit und Wiederholung. Termine kommen aus dem iPhone-Kalender oder werden in Optimus eingetragen.

Daten:
${kiKontext(X, now)}`;
}
export async function frageKI(X, now, frage, verlauf, siri) {
  const A = kiAnbieter();
  if (!A) return { fehler: "Die KI ist noch nicht eingerichtet. In Supabase unter «Edge Functions» → «Secrets» den Schlüssel GEMINI_API_KEY (Google AI Studio) hinterlegen." };
  const q = String(frage || "").trim().slice(0, 1000);
  if (!q) return { fehler: "Keine Frage empfangen." };
  const system = kiSystem(X, now, siri), t0 = Date.now();
  let r, modell = A.modell, hinweis = "";
  if (A.name === "gemini") {
    // Siri: schnelles Modell. Chat: gründliches Modell, bei Problemen automatisch das schnelle.
    modell = siri ? A.schnell : A.modell;
    r = await rufGemini(A, modell, system, verlauf, q, siri ? 25000 : 40000);
    if (r.fehler && r.retry && !siri && A.schnell !== modell && Date.now() - t0 < 48000) {
      const r2 = await rufGemini(A, A.schnell, system, verlauf, q, Math.max(10000, 58000 - (Date.now() - t0)));
      if (!r2.fehler) { hinweis = `Schnelles Modell, weil ${modell} ${r.grund === "zu langsam" ? "zu langsam war" : r.grund === "Kontingent aufgebraucht" ? "sein Gratis-Kontingent aufgebraucht hat" : "nicht verfügbar war"}.`; modell = A.schnell; }
      r = r2.fehler ? r : r2;
    }
  } else r = await rufClaude(A, system, verlauf, q);
  if (r.fehler) return { fehler: r.fehler };
  let antwort = String(r.text || "").replace(/ß/g, "ss").replace(/\s*\[[a-z][a-z0-9_]{3,40}\]/g, "").trim();
  if (siri) antwort = antwort.replace(/\*\*/g, "").replace(/^\s*[-•]\s+/gm, "").replace(/\n+/g, " ");
  return { antwort: antwort || (r.aktionen.length ? "Mein Vorschlag:" : "Dazu habe ich keine Antwort."), aktionen: r.aktionen, modell, sek: Math.round((Date.now() - t0) / 1000), hinweis };
}

// ---------- Widget (Scriptable) ----------
export function widgetDaten(X, now) {
  const { B, AK, EG, T } = X, D = (B && B.daten) || {}, k = now.k, A = (D.agenda || {})[k] || {}, done = D.abgehakt || {};
  const L = A.l || [], lx = L.filter((x) => done[x[0]]).length;
  const ev = eventsOn(B, AK, k, EG), tk = tasksAll(B, EG).filter((t) => t.due && t.due <= k);
  const ax = ev.filter((e) => done[e.id]).length;
  let fn = 0, fx = 0;
  if (A.f) { fn = 1; if (T) fx = T.tage && T.tage[k] ? 1 : 0; else { const log = ((D.fitness || {}).log || {})[k] || {}; fx = (A.f.ex || []).every(([id, sets]) => (log[id] || []).filter((s) => s && s.d).length >= sets) ? 1 : 0; } }
  const nowM = minsOf(now.hm), nx = ev.find((e) => e.st && minsOf(e.st) >= nowM && !done[e.id]);
  const offen = [...L.filter((x) => !done[x[0]]).map((x) => x[1]), ...tk.map((t) => t.t)];
  const hs = (D.hinweise || []).filter((h) => h && h.ex && okK(h.k) && h.k >= k).sort((a, b) => (a.k < b.k ? -1 : 1))[0];
  const sp = sperreText(B, k, T);
  return {
    datum: labelKey(k), stand: now.hm,
    ringe: { lernen: [lx, L.length], alltag: [ax, ev.length + tk.length], training: [fx, fn] },
    erledigt: [lx + ax + fx, L.length + ev.length + tk.length + fn],
    naechster: nx ? { zeit: nx.st, titel: nx.t } : null,
    offen: offen.slice(0, 5), mehr: Math.max(0, offen.length - 5),
    pruefung: hs ? { titel: hs.t, tage: dayIdx(hs.k) - dayIdx(k) } : null,
    sperre: sp ? (sp === "frei" ? "frei" : "gesperrt") : null,
  };
}

// ---------- Endpunkte mit persönlichem Schlüssel ----------
async function bodyText(req, url) {
  const q = url.searchParams.get("text");
  if (req.method !== "POST") return q || "";
  const t = await req.text().catch(() => "");
  const ct = (req.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) { try { const j = JSON.parse(t); return String(j.text ?? j.inhalt ?? j.daten ?? q ?? ""); } catch { /* Rohtext */ } }
  if (ct.includes("application/x-www-form-urlencoded")) { const f = new URLSearchParams(t); return f.get("text") || f.get("inhalt") || t; }
  return t || q || "";
}
async function tokenRoute(kind, url, req) {
  const uid = await tokenUid(url.searchParams.get(kind));
  if (!uid) return kind === "widget" ? json({ fehler: LINK_UNGUELTIG }) : text(LINK_UNGUELTIG);
  const now = zurich();
  if (kind === "widget") return json(widgetDaten(await userCtx(uid), now));
  const input = String(await bodyText(req, url)).slice(0, 200000);
  if (kind === "eingang") {
    const roh = input.replace(/\s+/g, " ").trim().slice(0, 500);
    if (!roh) return text("Nichts empfangen. Bitte nochmals sagen, was notiert werden soll.");
    const p = parseQuick(roh, now.k), istTermin = /^\s*termin\b/i.test(roh) || !!p.et || !!p.loc;
    const it = { id: "n" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), typ: istTermin && p.k ? "termin" : "aufgabe", t: p.title.slice(0, 200), roh, k: p.k || "", st: p.st, et: p.et, loc: p.loc, rep: p.rep, at: new Date().toISOString() };
    const EG = (await kvGet(KV.eingang(uid))) || [];
    EG.push(it); await kvSet(KV.eingang(uid), EG.slice(-200));
    const wann = [it.k ? shortK(it.k) : "", it.st].filter(Boolean).join(" ");
    return text(`${it.typ === "termin" ? "Termin notiert" : "Notiert"}: ${it.t}${wann ? ` (${wann})` : ""}`);
  }
  if (kind === "kalender") {
    const bis = addKey(now.k, 90), r = parseKalender(input, now.k, bis);
    if (!r.ev.length && r.bad) return text(`Kalender nicht übertragen: ${r.bad} Zeilen nicht lesbar. Erwartet: Titel | Start | Ende | Ganztägig | Ort.`);
    await kvSet(KV.kalender(uid), { at: new Date().toISOString(), bis, ev: r.ev.slice(0, 1500) });
    return text(`Kalender übertragen: ${r.ev.length} ${r.ev.length === 1 ? "Termin" : "Termine"} bis ${labelKey(bis)}${r.bad ? `, ${r.bad} Zeilen nicht lesbar` : ""}.`);
  }
  if (kind === "morgen") {
    const X = await userCtx(uid), min = schlafMinuten(input);
    if (min > 0) { X.S = { k: now.k, min, at: new Date().toISOString() }; await kvSet(KV.schlaf(uid), X.S); }
    const w = await wetter(settings(X.B).ort, now.k);
    return text(briefingText(X, now, w, min || (X.S && X.S.k === now.k ? X.S.min : 0)));
  }
  if (kind === "frage") {
    const X = await userCtx(uid), r = await frageKI(X, now, input, [], true);
    if (r.fehler) return text(r.fehler);
    if (r.aktionen.length) {
      const EG = X.EG.slice();
      for (const a of r.aktionen) EG.push({ id: "n" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), typ: "aktion", aktion: a, at: new Date().toISOString() });
      await kvSet(KV.eingang(uid), EG.slice(-200));
      return text(`${r.antwort} Ich übernehme das beim nächsten Öffnen von Optimus.`);
    }
    return text(r.antwort);
  }
  return text("Unbekannter Aufruf.");
}

// ---------- App-Sperre ----------
// Schlüssel = <user_id>.<HMAC(user_id)>; das Geheimnis wird beim ersten Aufruf erzeugt und in lernplan_push_config gespeichert.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
async function sperreSig(uid) {
  let v = await cfg("sperre_key");
  if (!v) {
    await db("POST", "lernplan_push_config", { k: "sperre_key", v: b64u(crypto.getRandomValues(new Uint8Array(32))) }, "resolution=ignore-duplicates,return=minimal");
    v = await cfg("sperre_key");
  }
  return b64u(await hmac(unb64u(v), enc.encode("sperre:" + uid))).slice(0, 32);
}
function sameText(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function tokenUid(token) {
  const t = String(token || ""), i = t.lastIndexOf(".");
  const uid = i > 0 ? t.slice(0, i) : "", sig = i > 0 ? t.slice(i + 1) : "";
  return UUID.test(uid) && sig && sameText(sig, await sperreSig(uid)) ? uid : null;
}
const LINK_UNGUELTIG = "Link ungültig. In Optimus unter Einstellungen → App-Sperre einen neuen Link erstellen.";

// ---------- Watch-Training ----------
// Zwei iOS-Automationen («Apple Watch-Training beginnt/endet») rufen ?training=<Schlüssel>&ev=start bzw. ev=ende auf.
// Ab MIN_MIN Minuten wartet das Training auf die Kalorien-Bestätigung: Health ist bei gesperrtem iPhone nicht lesbar,
// darum liest ein manuell gestarteter Kurzbefehl («Training bestätigen») die aktiven Kalorien im Zeitfenster
// (ev=von / ev=bis liefern Start und Ende) und meldet sie mit ev=kcal&wert=<Zahl>. Ab KCAL_MIN kcal zählt das Training.
// Ersatz: 1 Joker pro Woche (Mo–So).
// Gespeichert pro Konto als JSON in lernplan_push_config (k = "training:<user_id>"); dadurch braucht es kein neues SQL.
// Sobald dort ein Eintrag existiert, ist die Fitness-Pflicht für dieses Konto aktiv (Sperre, 18:00-Mitteilung, Haken in der App).
export const MIN_MIN = 15;
export const KCAL_MIN = 100;
const MAX_H = 6;
const OFFEN_H = 24; // so lange lässt sich ein Training nachträglich bestätigen
const trKey = (uid) => "training:" + uid;
async function trLoad(uid) {
  const v = await cfg(trKey(uid));
  try { return v ? JSON.parse(v) : null; } catch { return null; }
}
async function trSave(uid, T) {
  const d = Object.keys(T.tage || {}).sort(); while (d.length > 60) delete T.tage[d.shift()];
  const w = Object.keys(T.joker || {}).sort(); while (w.length > 12) delete T.joker[w.shift()];
  await db("POST", "lernplan_push_config", { k: trKey(uid), v: JSON.stringify(T) }, "resolution=merge-duplicates,return=minimal");
}
const weekKey = (k) => { const [y, m, d] = k.split("-").map(Number); return addKey(k, -((new Date(Date.UTC(y, m - 1, d)).getUTCDay() + 6) % 7)); };
const fresh = (T) => ({ tage: {}, joker: {}, start: null, offen: null, letzte: null, ...(T || {}) });
// Datum als ISO 8601 in Zürcher Zeit mit Offset (z. B. 2026-12-15T17:00:30+01:00); Kurzbefehle wandelt das in ein Datum um.
export function isoZurich(iso) {
  const d = new Date(iso), p = Object.fromEntries(new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }).formatToParts(d).map((x) => [x.type, x.value]));
  const off = Math.round((Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(d.getTime() / 1000) * 1000) / 60000);
  const a = Math.abs(off), hh = String(Math.floor(a / 60)).padStart(2, "0"), mm = String(a % 60).padStart(2, "0");
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}:${p.second}${off < 0 ? "-" : "+"}${hh}:${mm}`;
}
// Zahl aus Kurzbefehle: «230», «1’230», «1.230», «230,5», «230.5 kcal», «963 kJ»
export function parseKcal(s) {
  const t = String(s == null ? "" : s).trim();
  let n = t.replace(/[^\d.,]/g, "");
  if (!/\d/.test(n)) return NaN;
  if (/^\d{1,3}([.,]\d{3})+$/.test(n)) n = n.replace(/[.,]/g, "");
  else { const i = Math.max(n.lastIndexOf("."), n.lastIndexOf(",")); if (i >= 0) n = n.slice(0, i).replace(/[.,]/g, "") + "." + n.slice(i + 1); }
  const v = parseFloat(n);
  return isNaN(v) ? NaN : /kj/i.test(t) ? v / 4.184 : v;
}
const offenOk = (T, nowIso) => T && T.offen && Date.parse(nowIso || new Date().toISOString()) - Date.parse(T.offen.bis) <= OFFEN_H * 3600e3 ? T.offen : null;
export function trKcal(T0, wert, nowIso) {
  const T = fresh(T0), now = nowIso || new Date().toISOString(), o = offenOk(T, now);
  if (!o) return [T, "Kein Training zu bestätigen. Zuerst ein Krafttraining ab " + MIN_MIN + " Min mit der Watch aufzeichnen."];
  const v = parseKcal(wert);
  if (isNaN(v)) return [T, "Keine Kalorienzahl empfangen. Prüfe im Kurzbefehl den Kalorien-Link (am Ende muss «Gerundete Zahl» stehen)."];
  const kcal = Math.round(v);
  if (kcal < KCAL_MIN) {
    T.letzte = { art: "kcal-tief", zeit: now, kcal };
    return [T, kcal === 0
      ? `0 kcal gefunden. Hat «Kurzbefehle» Lesezugriff auf «Aktive Energie» (Einstellungen → Health → Datenzugriff)? Sonst in ein paar Minuten nochmals versuchen.`
      : `Erst ${kcal} von ${KCAL_MIN} kcal. Falls die Watch noch synchronisiert, in ein paar Minuten nochmals «Training bestätigen» ausführen.`];
  }
  T.tage[o.tag] = { quelle: "watch", min: o.min, kcal, von: o.von, bis: o.bis };
  T.offen = null; T.letzte = { art: "bestaetigt", zeit: now, kcal, min: o.min };
  return [T, `Bestätigt: ${o.min} Min, ${kcal} kcal. Du kannst jetzt im Fitness-Dashboard abhaken.`];
}
export function trEvent(T0, ev, nowIso) {
  const T = fresh(T0), now = nowIso || new Date().toISOString();
  if (ev === "start") { T.start = now; T.letzte = { art: "start", zeit: now }; return [T, `Trainingsstart erfasst (${zurich(now).hm}).`]; }
  const st = T.start, ms = st ? Date.parse(now) - Date.parse(st) : NaN;
  T.start = null;
  if (!(ms >= 0) || ms > MAX_H * 3600e3) { T.letzte = { art: "ohne-start", zeit: now }; return [T, "Trainingsende erfasst, aber kein Start. Dauer unbekannt, zählt nicht."]; }
  const min = Math.floor(ms / 60000), k = zurich(st).k;
  if (min < MIN_MIN) { T.letzte = { art: "kurz", zeit: now, min }; return [T, `Training zu kurz: ${min} Min (zählt ab ${MIN_MIN} Min).`]; }
  T.offen = { tag: k, min, von: st, bis: now };
  T.letzte = { art: "erkannt", zeit: now, min };
  return [T, `Krafttraining erkannt: ${min} Min. Jetzt iPhone entsperren und «Training bestätigen» ausführen (ab ${KCAL_MIN} kcal).`];
}
export function trJoker(T0, k, nowIso) {
  const T = fresh(T0), w = weekKey(k);
  if (T.tage[k]) return [T, "Für heute ist schon ein Training erfasst.", false];
  if (T.joker[w]) return [T, `Der Joker dieser Woche ist schon eingesetzt (${labelKey(T.joker[w])}).`, false];
  T.joker[w] = k; T.tage[k] = { quelle: "joker", zeit: nowIso || new Date().toISOString() };
  return [T, "Joker eingesetzt. Fitness zählt heute als erledigt.", true];
}
export function trView(T, k, nowIso) {
  const now = Date.parse(nowIso || new Date().toISOString()), tage = {}, w = weekKey(k);
  for (const [d, v] of Object.entries((T && T.tage) || {})) if (d >= addKey(k, -21) && d <= k) tage[d] = v;
  const st = T && T.start && now - Date.parse(T.start) <= MAX_H * 3600e3 ? T.start : null;
  const o = offenOk(T, nowIso);
  return { aktiv: !!T, heute: k, mindest: MIN_MIN, kcalMin: KCAL_MIN, tage, start: st, offen: o ? { tag: o.tag, min: o.min, von: o.von, bis: o.bis } : null, letzte: (T && T.letzte) || null, jokerTag: (T && T.joker && T.joker[w]) || null, jokerAb: addKey(w, 7) };
}
const fitOffen = (A, T, k) => A.f && T && !(T.tage || {})[k];
const fitGrund = (T, k) => { const o = offenOk(T); return o && o.tag === k ? `Kalorien bestätigen, ab ${KCAL_MIN} kcal` : `Watch-Training ab ${MIN_MIN} Min und ${KCAL_MIN} kcal`; };

// ---------- App-Sperre ----------
// Zählt: Lernplan-Punkte des Tages (Lernen, Ankis, Abgaben, eigene Einträge) und, sobald aktiv, das Watch-Training
// an Tagen mit geplanten Übungen. Kalender zählt nicht.
export function sperreText(B, k, T) {
  const D = (B && B.daten) || {};
  if (!D.agenda) return null;
  const A = D.agenda[k] || {}, done = D.abgehakt || {}, offen = (A.l || []).filter((x) => !done[x[0]]).map((x) => x[1]);
  if (fitOffen(A, T, k)) offen.push(`Fitness ${A.f.m || "Training"} (${fitGrund(T, k)})`);
  return offen.length ? `Noch ${offen.length} offen: ${offen.join(", ")}` : "frei";
}
async function sperreStatus(token) {
  try {
    const uid = await tokenUid(token);
    if (!uid) return text(LINK_UNGUELTIG);
    const [B, T] = await Promise.all([userData(uid), trLoad(uid)]);
    return text(sperreText(B, zurich().k, T) || "Keine Daten in Supabase. Optimus öffnen und anmelden.");
  } catch (e) {
    return text("Lernplan-Status nicht abrufbar: " + String(e && e.message || e));
  }
}
async function trainingEvent(token, ev, wert) {
  try {
    if (!["start", "ende", "von", "bis", "kcal"].includes(ev)) return text("Unbekanntes Ereignis. Erlaubt: ev=start, ende, von, bis oder kcal.");
    const uid = await tokenUid(token);
    if (!uid) return text(LINK_UNGUELTIG);
    const T0 = await trLoad(uid);
    if (ev === "von" || ev === "bis") {
      // Ohne offenes Training: jetzt (leeres Zeitfenster), damit der Kurzbefehl nicht abbricht
      const o = offenOk(T0), iso = o ? (ev === "von" ? o.von : o.bis) : new Date().toISOString();
      return text(isoZurich(iso));
    }
    const [T, msg] = ev === "kcal" ? trKcal(T0, wert) : trEvent(T0, ev);
    await trSave(uid, T);
    return text(msg);
  } catch (e) {
    return text("Training nicht gespeichert: " + String(e && e.message || e));
  }
}

async function userFromReq(req) {
  const a = req.headers.get("authorization") || "";
  if (!a.startsWith("Bearer ")) return null;
  const r = await fetch(`${sbUrl()}/auth/v1/user`, { headers: { apikey: serviceKey(), Authorization: a } });
  return r.ok ? await r.json() : null;
}
export async function handler(req) {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
    const url = new URL(req.url);
    if (req.method === "GET" && url.searchParams.has("vapid")) return json({ publicKey: (await vapid()).publicKey });
    if (req.method === "GET" && url.searchParams.has("sperre")) return await sperreStatus(url.searchParams.get("sperre"));
    if (url.searchParams.has("training")) return await trainingEvent(url.searchParams.get("training"), url.searchParams.get("ev"), url.searchParams.get("wert"));
    const tok = ["eingang", "kalender", "morgen", "frage", "widget"].find((p) => url.searchParams.has(p));
    if (tok) {
      try { return await tokenRoute(tok, url, req); }
      catch (e) { return tok === "widget" ? json({ fehler: String(e && e.message || e) }) : text("Optimus ist gerade nicht erreichbar: " + String(e && e.message || e)); }
    }
    const body = await req.json().catch(() => ({}));
    if (body.action === "cron") {
      const tok = await cfg("cron_token");
      if (!tok || req.headers.get("x-cron-token") !== tok) return json({ error: "forbidden" }, 403);
      return json(await runCron(body.now));
    }
    if (body.action === "test") {
      const user = await userFromReq(req);
      if (!user || !user.id) return json({ error: "unauthorized" }, 401);
      return json(await runTest(user.id));
    }
    if (body.action === "sperre-link") {
      const user = await userFromReq(req);
      if (!user || !user.id) return json({ error: "unauthorized" }, 401);
      return json({ token: `${user.id}.${await sperreSig(user.id)}` });
    }
    if (body.action === "training" || body.action === "joker") {
      const user = await userFromReq(req);
      if (!user || !user.id) return json({ error: "unauthorized" }, 401);
      const k = zurich().k;
      let T = await trLoad(user.id), msg = "", ok = true;
      if (body.action === "joker") { [T, msg, ok] = trJoker(T, k); if (ok) await trSave(user.id, T); }
      return json({ ...trView(T, k), ok, msg });
    }
    if (["status", "eingang-holen", "kalender-holen", "frage"].includes(body.action)) {
      const user = await userFromReq(req);
      if (!user || !user.id) return json({ error: "unauthorized" }, 401);
      const uid = user.id, now = zurich();
      if (body.action === "eingang-holen") {
        // Holen und leeren in einem Schritt, damit nichts doppelt übernommen wird
        const EG = (await kvGet(KV.eingang(uid))) || [];
        if (EG.length) await kvSet(KV.eingang(uid), []);
        return json({ eingang: EG });
      }
      if (body.action === "kalender-holen") return json((await kvGet(KV.kalender(uid))) || { at: null, ev: [] });
      if (body.action === "status") {
        const [AK, EG, S] = await Promise.all([kvGet(KV.kalender(uid)), kvGet(KV.eingang(uid)), kvGet(KV.schlaf(uid))]);
        const KA = kiAnbieter();
        return json({ ki: !!KA, anbieter: KA ? KA.name : "", modell: KA ? KA.modell : "", schnell: KA ? KA.schnell : "", kalender: AK ? { at: AK.at, n: (AK.ev || []).length } : null, eingang: (EG || []).length, schlaf: S && S.k === now.k ? S : null });
      }
      const X = await userCtx(uid);
      return json(await frageKI(X, now, body.text, body.verlauf, false));
    }
    return json({ error: "unknown action" }, 400);
  } catch (e) {
    return json({ error: String(e && e.message || e) }, 500);
  }
}

if (globalThis.Deno && typeof Deno.serve === "function") Deno.serve(handler);
