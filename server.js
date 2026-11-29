'use strict';
// جيت: خادم بسيط بدون مكتبات خارجية (Node 22+). التشغيل: node server.js
const http = require('node:http');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { qrSvg } = require('./qr.js');

const PORT = process.env.PORT || 3000;
const OWNER_KEY = process.env.OWNER_KEY || '';
const db = new DatabaseSync(process.env.DB_FILE || 'jeet.db');
db.exec(`
CREATE TABLE IF NOT EXISTS shops(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, slug TEXT UNIQUE NOT NULL,
  admin_key TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL, number INTEGER NOT NULL,
  item TEXT NOT NULL DEFAULT '', token TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL DEFAULT 'preparing', day TEXT NOT NULL,
  created_at INTEGER NOT NULL, ready_at INTEGER, coming_at INTEGER, done_at INTEGER);
CREATE INDEX IF NOT EXISTS orders_shop ON orders(shop_id, day);
CREATE TABLE IF NOT EXISTS menu_items(
  id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL, name TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0, category TEXT NOT NULL DEFAULT '', available INTEGER NOT NULL DEFAULT 1);
`);
for (const col of ["note TEXT NOT NULL DEFAULT ''", "mode TEXT NOT NULL DEFAULT ''", "mode_info TEXT NOT NULL DEFAULT ''", 'total REAL NOT NULL DEFAULT 0',
  "phone TEXT NOT NULL DEFAULT ''", 'stamped INTEGER NOT NULL DEFAULT 0', 'accepted_at INTEGER', "pay TEXT NOT NULL DEFAULT ''", 'rating INTEGER NOT NULL DEFAULT 0', "feedback TEXT NOT NULL DEFAULT ''"]) {
  try { db.exec('ALTER TABLE orders ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
for (const col of ['stamps_needed INTEGER NOT NULL DEFAULT 6', "reward TEXT NOT NULL DEFAULT 'مشروب مجاني'"]) {
  try { db.exec('ALTER TABLE shops ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
for (const col of ["map_url TEXT NOT NULL DEFAULT ''", "instagram TEXT NOT NULL DEFAULT ''", "tiktok TEXT NOT NULL DEFAULT ''", "snapchat TEXT NOT NULL DEFAULT ''"]) {
  try { db.exec('ALTER TABLE shops ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
for (const col of ["cr_number TEXT NOT NULL DEFAULT ''", "owner_phone TEXT NOT NULL DEFAULT ''", "address TEXT NOT NULL DEFAULT ''", 'branches INTEGER NOT NULL DEFAULT 1', "iban TEXT NOT NULL DEFAULT ''", "bank_holder TEXT NOT NULL DEFAULT ''"]) {
  try { db.exec('ALTER TABLE shops ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
for (const col of ['image BLOB', "image_mime TEXT NOT NULL DEFAULT ''", 'image_v INTEGER NOT NULL DEFAULT 0']) {
  try { db.exec('ALTER TABLE menu_items ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
for (const col of ["brand_color TEXT NOT NULL DEFAULT ''", 'logo BLOB', "logo_mime TEXT NOT NULL DEFAULT ''", 'brand_v INTEGER NOT NULL DEFAULT 0', "google_url TEXT NOT NULL DEFAULT ''"]) {
  try { db.exec('ALTER TABLE shops ADD COLUMN ' + col); } catch { /* موجود مسبقاً */ }
}
db.exec("UPDATE shops SET iban='', bank_holder='' WHERE iban!='' OR bank_holder!=''");
db.exec(`
CREATE TABLE IF NOT EXISTS loyalty(
  shop_id INTEGER NOT NULL, phone TEXT NOT NULL, stamps INTEGER NOT NULL DEFAULT 0,
  rewards INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(shop_id, phone));
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL, name TEXT NOT NULL, qty INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS order_items_order ON order_items(order_id);
`);


// ---------- الحماية ----------
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const ipOf = (req) => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || 'x';
const buckets = new Map();
function limited(name, ip, max, windowMs, count = true) {
  const k = name + '|' + ip, now = Date.now();
  let b = buckets.get(k);
  if (!b || b.reset < now) { b = { n: 0, reset: now + windowMs }; buckets.set(k, b); }
  if (count) b.n++;
  return b.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (b.reset < now) buckets.delete(k); for (const [k, t] of tickets) if (t.exp < now) tickets.delete(k); }, 60000).unref();
const tickets = new Map(); // تذاكر الاستماع للوحة الكاشير (لا تمنح أي صلاحية غير استقبال التنبيهات)
const sha = (v) => crypto.createHash('sha256').update(String(v)).digest('hex');
const js = (v) => JSON.stringify(v).replace(/</g, '\\u003c'); // آمن للإدراج داخل <script>
const baseUrl = (req) => {
  const env = (process.env.PUBLIC_URL || '').replace(/\/$/, ''); if (env) return env;
  const host = /^[\w.\-:]+$/.test(req.headers.host || '') ? req.headers.host : 'localhost';
  const proto = (TRUST_PROXY && /^https?$/.test(req.headers['x-forwarded-proto'] || '')) ? req.headers['x-forwarded-proto'] : 'http';
  return proto + '://' + host;
};
const tooMany = (res) => json(res, 429, { error: 'محاولات كثيرة، حاول بعد قليل' });
// نخزّن بصمة المفتاح فقط، ونحوّل المفاتيح القديمة المخزنة كنص
for (const r of db.prepare('SELECT id, admin_key FROM shops WHERE length(admin_key)=32').all()) {
  db.prepare('UPDATE shops SET admin_key=? WHERE id=?').run(sha(r.admin_key), r.id);
}

// ---------- إشعارات الجوال (Web Push بدون مكتبات) ----------
db.exec(`
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS push_subs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL, endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL, auth TEXT NOT NULL, UNIQUE(order_id, endpoint));
`);
function loadVapid() {
  let row = db.prepare("SELECT v FROM kv WHERE k='vapid_priv'").get();
  if (!row) {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    row = { v: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
    db.prepare("INSERT INTO kv(k,v) VALUES('vapid_priv',?)").run(row.v);
  }
  const privateKey = crypto.createPrivateKey(row.v);
  const jwk = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
  const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  return { privateKey, pubB64: pub.toString('base64url') };
}
const VAPID = loadVapid();
// RFC 8291 (aes128gcm)
function encryptPush(payload, p256dhB64, authB64, fixed) {
  const ua = Buffer.from(p256dhB64, 'base64url'), auth = Buffer.from(authB64, 'base64url');
  const ecdh = crypto.createECDH('prime256v1');
  if (fixed) ecdh.setPrivateKey(fixed.priv); else ecdh.generateKeys();
  const asPub = ecdh.getPublicKey();
  const secret = ecdh.computeSecret(ua);
  const salt = fixed ? fixed.salt : crypto.randomBytes(16);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPub]);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', secret, auth, keyInfo, 32));
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const hdr = Buffer.alloc(21); salt.copy(hdr, 0); hdr.writeUInt32BE(4096, 16); hdr.writeUInt8(65, 20);
  return Buffer.concat([hdr, asPub, ct]);
}
function decryptPush(body, uaPrivB64, uaPubB64, authB64) { // للاختبار فقط
  const salt = body.subarray(0, 16), idlen = body[20], asPub = body.subarray(21, 21 + idlen), ct = body.subarray(21 + idlen);
  const ua = Buffer.from(uaPubB64, 'base64url'), auth = Buffer.from(authB64, 'base64url');
  const ecdh = crypto.createECDH('prime256v1'); ecdh.setPrivateKey(Buffer.from(uaPrivB64, 'base64url'));
  const secret = ecdh.computeSecret(asPub);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPub]);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', secret, auth, keyInfo, 32));
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const d = crypto.createDecipheriv('aes-128-gcm', cek, nonce); d.setAuthTag(ct.subarray(ct.length - 16));
  const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  return pt.subarray(0, pt.lastIndexOf(2)).toString();
}
function vapidHeader(endpoint) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const data = b64({ typ: 'JWT', alg: 'ES256' }) + '.' + b64({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: process.env.VAPID_SUBJECT || 'mailto:admin@example.com' });
  const sig = crypto.sign('sha256', Buffer.from(data), { key: VAPID.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return 'vapid t=' + data + '.' + sig + ', k=' + VAPID.pubB64;
}
// نقبل فقط خدمات الإشعارات المعروفة، حتى لا يصير الخادم وسيلة لإرسال طلبات لأي عنوان
const PUSH_HOSTS = ['fcm.googleapis.com', 'push.services.mozilla.com', 'push.apple.com', 'notify.windows.com'];
function pushEndpointOk(ep) {
  let u; try { u = new URL(ep); } catch { return false; }
  if (process.env.PUSH_TEST === '1' && u.protocol === 'http:' && u.hostname === 'localhost') return true;
  return u.protocol === 'https:' && !u.port && PUSH_HOSTS.some((h) => u.hostname === h || u.hostname.endsWith('.' + h));
}
function sendPush(sub, obj) {
  return new Promise((resolve) => {
    const body = encryptPush(JSON.stringify(obj), sub.p256dh, sub.auth);
    const u = new URL(sub.endpoint); const lib = u.protocol === 'http:' ? http : require('node:https');
    const r = lib.request(u, { method: 'POST', timeout: 8000, headers: { 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', 'content-length': body.length, ttl: '120', urgency: 'high', authorization: vapidHeader(sub.endpoint) } },
      (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    r.on('error', () => resolve(0)); r.on('timeout', () => { r.destroy(); resolve(0); }); r.end(body);
  });
}
async function notifyReady(order, shop) {
  const subs = db.prepare('SELECT * FROM push_subs WHERE order_id=?').all(order.id);
  for (const sub of subs) {
    if (!pushEndpointOk(sub.endpoint)) continue;
    const code = await sendPush(sub, { title: 'طلبك جاهز!', body: shop.name + ' · طلب #' + order.number + '، تعال استلمه', url: '/o/' + order.token, tag: 'order-' + order.id, icon: shop.logo ? '/logo/' + shop.slug + '?v=' + shop.brand_v : undefined });
    if (code === 404 || code === 410) db.prepare('DELETE FROM push_subs WHERE id=?').run(sub.id);
  }
}
const SW_JS = `self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
e.waitUntil(self.registration.showNotification(d.title||'جيت',{body:d.body||'',icon:d.icon,tag:d.tag,data:{url:d.url||'/'},dir:'rtl',lang:'ar',vibrate:[300,150,300,150,300],requireInteraction:true}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const u=(e.notification.data&&e.notification.data.url)||'/';
e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{for(const c of l){if(c.url.indexOf(u)>-1&&'focus' in c)return c.focus()}return self.clients.openWindow(u)}))});`;

// ---------- قنوات التحديث اللحظي (SSE) ----------
const channels = new Map(); // اسم القناة -> مجموعة اتصالات
const ipConns = new Map();
function subscribe(name, res, ip) {
  if ((ipConns.get(ip) || 0) >= 30) { res.writeHead(429); return res.end(); }
  ipConns.set(ip, (ipConns.get(ip) || 0) + 1);
  res.on('close', () => ipConns.set(ip, Math.max(0, (ipConns.get(ip) || 1) - 1)));
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
  res.write('retry: 2000\n\n');
  if (!channels.has(name)) channels.set(name, new Set());
  channels.get(name).add(res);
  res.on('close', () => channels.get(name)?.delete(res));
}
function publish(name) {
  for (const res of channels.get(name) || []) res.write('data: update\n\n');
}
setInterval(() => { for (const set of channels.values()) for (const r of set) r.write(': ping\n\n'); }, 25000).unref();

// ---------- أدوات ----------
const today = () => new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Riyadh' });
const rand = (n) => crypto.randomBytes(n).toString('hex');
const json = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); res.end(JSON.stringify(body)); };
const html = (res, body) => { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(body); };
function readBody(req, max = 20000) {
  return new Promise((resolve) => {
    let d = ''; req.on('data', (c) => { d += c; if (d.length > max) { resolve({ __big: true }); req.destroy(); } });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch { resolve({}); } });
  });
}
db.exec('CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, shop_id INTEGER NOT NULL, created_at INTEGER NOT NULL)');
try { db.exec("ALTER TABLE shops ADD COLUMN pass_hash TEXT NOT NULL DEFAULT ''"); } catch { /* موجود */ }
try { db.exec('ALTER TABLE shops ADD COLUMN paid_until INTEGER NOT NULL DEFAULT 0'); } catch { /* موجود */ }
const TRIAL_MS = 14 * 864e5, PRICE = process.env.PRICE || '79';
const PAYINFO = { bank: process.env.PAY_BANK || '', holder: process.env.PAY_HOLDER || '', iban: process.env.PAY_IBAN || '', price: PRICE };
function billingOf(s) {
  const now = Date.now(), ends = Math.max(s.paid_until || 0, s.created_at + TRIAL_MS);
  const state = (s.paid_until || 0) > now ? 'active' : (s.created_at + TRIAL_MS > now ? 'trial' : 'expired');
  return { state, days_left: Math.max(0, Math.ceil((ends - now) / 864e5)), ends };
}
const SESSION_MS = 90 * 864e5;
function hashPass(pw) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + crypto.scryptSync(pw, salt, 32).toString('hex'); }
function checkPass(pw, stored) {
  const [sa, h] = String(stored || '').split(':'); if (!sa || !h) return false;
  const a = crypto.scryptSync(String(pw), Buffer.from(sa, 'hex'), 32), b = Buffer.from(h, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const passErr = (pw) => { pw = String(pw || ''); return pw.length < 6 ? 'كلمة المرور 6 أحرف أو أرقام على الأقل' : pw.length > 100 ? 'كلمة المرور طويلة' : null; };
const shopByKey = (k) => {
  if (!k) return null; const h = sha(k);
  const a = db.prepare('SELECT * FROM shops WHERE admin_key=?').get(h); if (a) return a;
  const se = db.prepare('SELECT shop_id FROM sessions WHERE token_hash=? AND created_at>?').get(h, Date.now() - SESSION_MS);
  return se ? db.prepare('SELECT * FROM shops WHERE id=?').get(se.shop_id) : null;
};
const shopBySlug = (s) => db.prepare('SELECT * FROM shops WHERE slug=?').get(s);
const MODES = { pickup: 'استلام من المحل', car: 'من السيارة', table: 'على الطاولة' };
const PAYS = { cash: 'كاش عند الاستلام', card: 'بطاقة / مدى عند الاستلام', applepay: 'Apple Pay عند الاستلام' };
const pub = (o) => ({ id: o.id, number: o.number, item: o.item, status: o.status, token: o.token, mode: o.mode, note: o.note || '', mode_info: o.mode ? (MODES[o.mode] + (o.mode_info ? ': ' + o.mode_info : '')) : '', total: o.total, pay: PAYS[o.pay] || '' });
function normPhone(v) {
  let d = String(v || '').replace(/[٠-٩]/g, (c) => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/[^0-9]/g, '').replace(/^00/, '');
  if (/^05\d{8}$/.test(d)) d = '966' + d.slice(1); else if (/^5\d{8}$/.test(d)) d = '966' + d;
  return /^9665\d{8}$/.test(d) ? d : null;
}
const brandOf = (s) => ({ color: s.brand_color || '', logo: s.logo ? '/logo/' + s.slug + '?v=' + s.brand_v : null });
function sniffImage(b) {
  if (b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length > 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}
const GOOGLE_HOSTS = new Set(['google.com', 'www.google.com', 'maps.google.com', 'search.google.com', 'google.com.sa', 'www.google.com.sa', 'g.page', 'goo.gl', 'maps.app.goo.gl', 'g.co', 'share.google']);
function googleUrlOk(u) { try { const x = new URL(u); return x.protocol === 'https:' && GOOGLE_HOSTS.has(x.hostname) && u.length <= 500; } catch { return false; } }
const toLatinDigits = (v) => String(v || '').replace(/[٠-٩]/g, (c) => '٠١٢٣٤٥٦٧٨٩'.indexOf(c));
const MAP_HOSTS = new Set([...GOOGLE_HOSTS, 'maps.apple.com']);
function mapUrlOk(u) { try { const x = new URL(u); return x.protocol === 'https:' && MAP_HOSTS.has(x.hostname) && u.length <= 500; } catch { return false; } }
function cleanHandle(v) {
  let h = String(v || '').trim().replace(/\s/g, ''); if (!h) return '';
  if (h.includes('/')) h = h.split('?')[0].split('/').filter(Boolean).pop() || '';
  h = h.replace(/^@/, ''); return /^[A-Za-z0-9._]{1,40}$/.test(h) ? h : null;
}
function validateProfile(b, needSocial) {
  const name = String(b.name || '').trim().slice(0, 60); if (!name) return { error: 'اسم المحل مطلوب' };
  const cr = toLatinDigits(b.cr_number).replace(/\s/g, ''); if (!/^\d{10}$/.test(cr)) return { error: 'رقم السجل التجاري لازم يكون 10 أرقام' };
  const phone = normPhone(b.owner_phone); if (!phone) return { error: 'اكتب رقم جوال سعودي صحيح، مثل 0551234567' };
  const address = String(b.address || '').trim().slice(0, 200); if (address.length < 5) return { error: 'اكتب عنوان المحل' };
  const branches = Math.floor(Number(toLatinDigits(b.branches))); if (!(branches >= 1 && branches <= 999)) return { error: 'عدد الفروع من 1 إلى 999' };
  const out = { name, cr, phone, address, branches, map_url: null, instagram: null, tiktok: null, snapchat: null };
  if (b.map_url !== undefined) { const u = String(b.map_url || '').trim(); if (u && !mapUrlOk(u)) return { error: 'رابط الخريطة لازم يكون رابط من Google Maps أو Apple Maps (https)' }; out.map_url = u; }
  for (const [k, label] of [['instagram', 'إنستقرام'], ['tiktok', 'تيك توك'], ['snapchat', 'سناب']]) {
    if (b[k] !== undefined) { const h = cleanHandle(b[k]); if (h === null) return { error: 'اسم حساب ' + label + ' غير صحيح (حروف إنجليزية وأرقام فقط)' }; out[k] = h; }
  }
  if (needSocial && !(out.instagram || out.tiktok || out.snapchat)) return { error: 'اكتب حساب واحد على الأقل من حسابات المحل (إنستقرام أو تيك توك أو سناب)' };
  return out;
}
const profileOf = (s) => ({ name: s.name, slug: s.slug, cr_number: s.cr_number, owner_phone: s.owner_phone, address: s.address, branches: s.branches, map_url: s.map_url, instagram: s.instagram, tiktok: s.tiktok, snapchat: s.snapchat, welcome: s.welcome || '' });
const linksOf = (s) => ({ map: s.map_url || null, instagram: s.instagram ? 'https://instagram.com/' + s.instagram : null, tiktok: s.tiktok ? 'https://www.tiktok.com/@' + s.tiktok : null, snapchat: s.snapchat ? 'https://www.snapchat.com/add/' + s.snapchat : null });
for (const c of ["name TEXT NOT NULL DEFAULT ''", 'code INTEGER NOT NULL DEFAULT 0']) { try { db.exec('ALTER TABLE loyalty ADD COLUMN ' + c); } catch { /* موجود */ } }
try { db.exec("ALTER TABLE shops ADD COLUMN welcome TEXT NOT NULL DEFAULT ''"); } catch { /* موجود */ }
for (const c of ['claim_at INTEGER NOT NULL DEFAULT 0', 'redeemed_at INTEGER NOT NULL DEFAULT 0']) { try { db.exec('ALTER TABLE loyalty ADD COLUMN ' + c); } catch { /* موجود */ } }
const cleanName = (v) => String(v || '').replace(/[<>\r\n]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 30);
function ensureCard(shopId, phone, name) {
  db.prepare('INSERT INTO loyalty(shop_id,phone) VALUES(?,?) ON CONFLICT(shop_id,phone) DO NOTHING').run(shopId, phone);
  let r = db.prepare('SELECT * FROM loyalty WHERE shop_id=? AND phone=?').get(shopId, phone);
  if (!r.code) {
    const n = db.prepare('SELECT MAX(COALESCE(MAX(code),0),100)+1 AS n FROM loyalty WHERE shop_id=?').get(shopId).n;
    db.prepare('UPDATE loyalty SET code=? WHERE shop_id=? AND phone=?').run(n, shopId, phone);
  }
  if (name) db.prepare('UPDATE loyalty SET name=? WHERE shop_id=? AND phone=?').run(name, shopId, phone);
  return db.prepare('SELECT * FROM loyalty WHERE shop_id=? AND phone=?').get(shopId, phone);
}
function cardFor(shopId, phone) {
  if (!phone) return null;
  const r = ensureCard(shopId, phone);
  return { stamps: r.stamps, rewards: r.rewards, name: r.name, code: r.code, claim: r.claim_at > 0 && r.rewards > 0, just: r.redeemed_at > 0 && Date.now() - r.redeemed_at < 600000 };
}
function award(shop, order) {
  db.prepare('INSERT INTO loyalty(shop_id,phone) VALUES(?,?) ON CONFLICT(shop_id,phone) DO NOTHING').run(shop.id, order.phone);
  const row = db.prepare('SELECT * FROM loyalty WHERE shop_id=? AND phone=?').get(shop.id, order.phone);
  let st = row.stamps + 1, rw = row.rewards;
  if (st >= shop.stamps_needed) { st -= shop.stamps_needed; rw += 1; }
  db.prepare('UPDATE loyalty SET stamps=?, rewards=? WHERE shop_id=? AND phone=?').run(st, rw, shop.id, order.phone);
  db.prepare('UPDATE orders SET stamped=1 WHERE id=?').run(order.id);
}
const dayStr = (msAgo) => new Date(Date.now() - msAgo).toLocaleDateString('en-CA', { timeZone: 'Asia/Riyadh' });
const csvCell = (v) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
const MENU_COLS = 'id, shop_id, name, price, category, available, image_v, (image IS NOT NULL) AS has_img';
const menuRow = (m) => ({ id: m.id, name: m.name, price: m.price, category: m.category, available: !!m.available, image: m.has_img ? '/img/' + m.id + '?v=' + m.image_v : null });
const parseImage = (dataUrl, maxBytes = 150000) => {
  const mm = /^data:image\/(?:png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!mm) return { error: 'صيغة الصورة غير مدعومة' };
  const buf = Buffer.from(mm[1], 'base64');
  if (buf.length > maxBytes) return { error: 'الصورة كبيرة، جرّب صورة أصغر' };
  const mime = sniffImage(buf); if (!mime) return { error: 'الملف ليس صورة صحيحة' };
  return { buf, mime };
};
function slugify(name) {
  const base = (name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')) || 'shop';
  let slug = base + '-' + rand(2);
  return slug;
}

// ---------- الصفحات ----------
const CARD_JS = `
function ink(c){const n=parseInt(c.slice(1),16);return (((n>>16)*299+((n>>8)&255)*587+(n&255)*114)/1000)>150?'#0B2A2E':'#FFFFFF'}
function brandCard(o){
  const C=o.color||'#0E6B6B',T=ink(C),mkEl=(t,css,x)=>{const e=document.createElement(t);if(css)e.style.cssText=css;if(x!=null)e.textContent=x;return e};
  const d=mkEl('div','background:'+C+';color:'+T+';border-radius:26px;padding:20px;box-shadow:0 8px 24px rgba(11,42,46,.18);text-align:right;display:flex;flex-direction:column;gap:16px');
  const h=mkEl('div','display:flex;align-items:center;gap:12px');
  if(o.logo){const i=mkEl('img','width:52px;height:52px;border-radius:14px;object-fit:contain;background:#fff;padding:3px');i.src=o.logo;i.alt='';h.append(i)}
  const t=mkEl('div','flex:1;min-width:0');t.append(mkEl('strong','display:block;font-size:19px',o.name),mkEl('span','font-size:13px;opacity:.85','اجمع '+o.needed+' أختام واحصل على: '+o.reward));h.append(t);d.append(h);
  const g=mkEl('div','display:flex;flex-direction:column;align-items:center;gap:10px');
  const rows=Math.ceil(o.needed/6),per=Math.ceil(o.needed/rows);let k=0;
  for(let r=0;r<rows;r++){const rw=mkEl('div','display:flex;gap:8px;justify-content:center');
    for(let n=0;n<per&&k<o.needed;n++,k++){const on=k<o.stamps,c=mkEl('div','position:relative;width:46px;height:54px;flex:0 0 auto'+(on?'':';opacity:.6'));
      c.innerHTML=on?'<svg viewBox="0 0 48 56" width="46" height="54" aria-hidden="true"><rect x="7" y="3" width="34" height="8" rx="3" fill="'+T+'" opacity=".85"/><path d="M10 11h28l-4 41a3 3 0 0 1-3 3H17a3 3 0 0 1-3-3z" fill="#fff"/></svg>':'<svg viewBox="0 0 48 56" width="46" height="54" aria-hidden="true"><rect x="7" y="3" width="34" height="8" rx="3" fill="none" stroke="'+T+'" stroke-width="2" stroke-dasharray="4 3"/><path d="M10 11h28l-4 41a3 3 0 0 1-3 3H17a3 3 0 0 1-3-3z" fill="none" stroke="'+T+'" stroke-width="2" stroke-dasharray="4 3"/></svg>';
      if(on){if(o.logo){const i=mkEl('img','position:absolute;left:12px;top:20px;width:22px;height:22px;object-fit:contain');i.src=o.logo;i.alt='';c.append(i)}else c.append(mkEl('div','position:absolute;left:0;right:0;top:20px;text-align:center;font-size:20px;font-weight:700;color:'+C,'✓'))}
      rw.append(c)}
    g.append(rw)}
  d.append(g);
  const row=mkEl('div','display:flex;justify-content:space-between;gap:10px');
  const cell=(l,v)=>{const x=mkEl('div','flex:1;min-width:0');x.append(mkEl('div','font-size:12px;opacity:.8',l),mkEl('div','font-size:17px;font-weight:600;word-break:break-word',v));return x};
  row.append(cell('العميل',o.person||'—'),cell('رقم الطلب',o.order!=null?'#'+o.order:'—'),cell('متبقي للجائزة',String(Math.max(0,o.needed-o.stamps))));d.append(row);
  if(o.rewards>0)d.append(mkEl('div','background:'+T+';color:'+C+';border-radius:12px;padding:8px 12px;font-weight:600;text-align:center','مكافآت جاهزة: '+o.rewards));
  if(o.qr){const bx=mkEl('div','align-self:center;background:#fff;border-radius:18px;padding:12px 12px 8px;text-align:center;color:#0B2A2E');
    const im=mkEl('img','width:150px;height:150px;display:block');im.src=o.qr;im.alt='رمز البطاقة';bx.append(im,mkEl('div','font-size:15px;font-weight:600;margin-top:4px','بطاقة رقم '+o.code));d.append(bx)}
  return d}
`;
const CSS = `
:root{--ink:#0B2A2E;--teal:#0E6B6B;--mint:#E3F4EE;--sun:#FFC93C;--line:#CFE3DC;--muted:#3F6166}
*{box-sizing:border-box}body{margin:0;font-family:'IBM Plex Sans Arabic',system-ui,sans-serif;background:#F7FBF9;color:var(--ink);line-height:1.7}
h1,h2,h3{font-family:'Readex Pro',system-ui,sans-serif;margin:0;line-height:1.3}
button,input{font:inherit}button{cursor:pointer}
.btn{min-height:46px;padding:0 22px;border:0;border-radius:14px;background:var(--teal);color:#fff;font-weight:600;font-size:17px}
.btn.alt{background:#fff;color:var(--ink);border:1px solid #9CC9BE}.btn.sun{background:var(--sun);color:var(--ink)}
input{min-height:46px;padding:0 14px;border:1px solid #9CC9BE;border-radius:12px;background:#fff;width:100%}
.card{background:#fff;border:1px solid var(--line);border-radius:20px;padding:20px}
.wrap{max-width:760px;margin:0 auto;padding:20px}
.badge{font-size:13px;font-weight:600;padding:3px 12px;border-radius:999px;background:#EDF3F1;color:var(--muted)}
.badge.ready{background:var(--sun);color:var(--ink)}.badge.coming{background:var(--teal);color:#fff}
a{color:var(--teal)}
@keyframes shake{0%,100%{transform:rotate(0)}20%{transform:rotate(-9deg)}40%{transform:rotate(9deg)}60%{transform:rotate(-6deg)}80%{transform:rotate(6deg)}}
.shake{animation:shake 1s infinite;display:inline-block}
@media (prefers-reduced-motion:reduce){.shake{animation:none}}
@media print{body.pq #app{display:none}body.pq #qrm{position:static!important;background:#fff!important}body.pq .noprint{display:none!important}}
`;
const HEAD = (title, extra = '') => `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600&family=Readex+Pro:wght@600;700&display=swap"><style>${CSS}</style>${extra}</head><body>`;
const BELL = '<svg width="72" height="72" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>';

const adminPage = () => HEAD('لوحة جيت') + `
<div class="wrap" id="app"></div>
<script>
${CARD_JS}
const $=(s,r=document)=>r.querySelector(s);
const el=(t,a={},...k)=>{const e=document.createElement(t);for(const[x,v]of Object.entries(a)){if(x==='class')e.className=v;else if(x.startsWith('on'))e[x]=v;else e.setAttribute(x,v)}k.flat().forEach(c=>{if(c!=null&&c!==false)e.append(c)});return e};
let key=localStorage.getItem('jeetKey'),shop=null,orders=[],menu=[],es=null;
const api=(p,m='GET',b)=>fetch(p,{method:m,headers:{'content-type':'application/json','x-key':key||''},body:b?JSON.stringify(b):undefined}).then(r=>r.json());
async function boot(){
  if(!key)return /[?&]login/.test(location.search)?login():signup();
  const r=await api('/api/me'); if(r.error){localStorage.removeItem('jeetKey');key=null;return signup()}
  shop=r.shop;billing=r.billing;payinfo=r.pay; await load(); render(); if(es)es.close(); const tk=await api('/api/events/ticket','POST'); es=new EventSource('/api/events/admin?t='+tk.t); es.onerror=()=>{if(es.readyState===2)setTimeout(boot,5000)}; es.onmessage=async()=>{await load();const f=document.activeElement;if(f&&f.tagName==='INPUT'&&f.value)return;render()};
}
function profileForm(init,links,signupMode){
  const F=[['name','اسم المحل','',{}],['cr_number','رقم السجل التجاري (10 أرقام)','',{inputmode:'numeric',maxlength:10,dir:'ltr'}],['owner_phone','رقم الجوال','05xxxxxxxx',{inputmode:'tel',dir:'ltr'}],['address','عنوان المحل (المدينة والحي والشارع)','',{}],['branches','عدد الفروع','',{inputmode:'numeric'}]];
  if(signupMode)F.push(['password','كلمة المرور (6 أحرف أو أرقام على الأقل) للدخول من أي جهاز','',{type:'password',dir:'ltr',autocomplete:'new-password'}]);
  if(links)F.push(['map_url','رابط موقع المحل على الخريطة (Google Maps) - اختياري','https://maps.app.goo.gl/...',{dir:'ltr'}],['instagram','حساب إنستقرام'+(signupMode?'':' - اختياري')+'','username',{dir:'ltr'}],['tiktok','حساب تيك توك'+(signupMode?'':' - اختياري')+'','username',{dir:'ltr'}],['snapchat','حساب سناب'+(signupMode?'':' - اختياري')+'','username',{dir:'ltr'}]);
  const f={},err=el('p',{style:'margin:0;color:#9b2c2c'});
  const node=el('div',{style:'display:flex;flex-direction:column;gap:12px'},F.map(([k,l,ph,a])=>{f[k]=el('input',Object.assign({placeholder:ph,value:init[k]==null?'':String(init[k])},a));return el('label',{style:'font-size:14px'},l,f[k])}),err);
  const get=()=>Object.fromEntries(F.map(([k])=>[k,f[k].value]));
  return{node,get,err};
}
function signup(){
  const app=$('#app');app.replaceChildren();
  const pf=profileForm({branches:1},true,true);
  app.append(el('div',{class:'card',style:'margin-top:40px;display:flex;flex-direction:column;gap:14px'},
    el('h1',{},'سجّل محلك في جيت'),el('p',{style:'margin:0;color:var(--muted)'},'عبّي بيانات محلك وابدأ استقبال الطلبات. اكتب حساب واحد على الأقل من حساباتك، وتظهر للعميل في صفحة طلبه.'),pf.node,
    el('p',{style:'margin:0;font-size:13px;color:var(--muted)'},'بالتسجيل توافق على ',el('a',{href:'/terms',target:'_blank'},'الشروط'),' و',el('a',{href:'/privacy',target:'_blank'},'سياسة الخصوصية'),'.'),
    el('button',{class:'btn alt',onclick:login},'عندي حساب؟ سجّل دخول'),
    el('button',{class:'btn',onclick:async()=>{pf.err.textContent='';const r=await fetch('/api/shops',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(pf.get())}).then(r=>r.json());if(r.error){pf.err.textContent=r.error;return}localStorage.setItem('jeetKey',r.key);key=r.key;boot()}},'ابدأ')));
}
function login(){
  const app=$('#app');app.replaceChildren();
  const ph=el('input',{placeholder:'05xxxxxxxx',inputmode:'tel',dir:'ltr'}),pw=el('input',{type:'password',placeholder:'كلمة المرور',dir:'ltr',autocomplete:'current-password'}),err=el('p',{style:'margin:0;color:#9b2c2c'});
  const go=async()=>{err.textContent='';const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({phone:ph.value,password:pw.value})}).then(r=>r.json());if(r.error){err.textContent=r.error;return}localStorage.setItem('jeetKey',r.key);key=r.key;boot()};
  pw.onkeydown=e=>{if(e.key==='Enter')go()};
  app.append(el('div',{class:'card',style:'margin-top:40px;display:flex;flex-direction:column;gap:14px'},el('h1',{},'تسجيل الدخول'),el('p',{style:'margin:0;color:var(--muted)'},'ادخل برقم جوال المحل وكلمة المرور.'),ph,pw,err,el('button',{class:'btn',onclick:go},'دخول'),el('button',{class:'btn alt',onclick:signup},'تسجيل محل جديد')));
}
function profileTab(app){
  const bc=billCard();if(bc)app.append(bc);
  const pf=profileForm(shop,true),ok=el('p',{style:'margin:0;color:var(--teal)'});
  app.append(el('div',{class:'card',style:'display:flex;flex-direction:column;gap:14px'},el('h3',{},'بيانات المحل'),
    el('p',{style:'margin:0;color:var(--muted);font-size:14px'},'بيانات المحل (السجل والجوال والعنوان) خاصة بك ولا تظهر للعملاء. رابط الخريطة وحسابات التواصل تظهر للعميل في صفحة طلبه.'),pf.node,
    el('button',{class:'btn',onclick:async()=>{pf.err.textContent='';ok.textContent='';const r=await api('/api/profile','POST',pf.get());if(r.error){pf.err.textContent=r.error;return}shop=r.shop;ok.textContent='تم الحفظ'}},'حفظ'),ok));
  const wt=el('textarea',{maxlength:160,rows:3,placeholder:'مثال: أهلاً بك في '+shop.name+' ☕ طلبك يجهز خلال ١٠ دقائق',style:'width:100%;border:1px solid #9CC9BE;border-radius:12px;padding:10px;font:inherit'}),wm=el('p',{style:'margin:0'});wt.value=shop.welcome||'';
  app.append(el('div',{class:'card',style:'display:flex;flex-direction:column;gap:12px;margin-top:12px'},el('h3',{},'رسالة الترحيب'),
    el('p',{style:'margin:0;color:var(--muted);font-size:14px'},'تظهر للعميل في شاشة ترحيب بشعارك ولونك قبل ما يفتح المنيو. اتركها فاضية لتظهر الرسالة الافتراضية.'),wt,
    el('button',{class:'btn',onclick:async()=>{const r=await api('/api/welcome','POST',{welcome:wt.value});wm.style.color=r.error?'#9b2c2c':'var(--teal)';wm.textContent=r.error||'تم الحفظ';if(!r.error)shop.welcome=r.welcome}},'حفظ الرسالة'),wm));
  const np=el('input',{type:'password',placeholder:'كلمة مرور جديدة',dir:'ltr',autocomplete:'new-password'}),pm=el('p',{style:'margin:0'});
  app.append(el('div',{class:'card',style:'display:flex;flex-direction:column;gap:12px;margin-top:12px'},el('h3',{},'الدخول والأمان'),
    el('p',{style:'margin:0;color:var(--muted);font-size:14px'},'تدخل من أي جهاز برقم جوال المحل وكلمة المرور.'),np,
    el('button',{class:'btn',onclick:async()=>{const r=await api('/api/password','POST',{password:np.value});pm.style.color=r.error?'#9b2c2c':'var(--teal)';pm.textContent=r.error||'تم حفظ كلمة المرور';if(!r.error)np.value=''}},'حفظ كلمة المرور'),pm,
    el('button',{class:'btn alt',onclick:()=>{localStorage.removeItem('jeetKey');key=null;if(es)es.close();login()}},'تسجيل خروج')));
}
let rewardName='';let claims=[];async function load(){const o=await api('/api/orders');orders=o.orders;claims=o.claims||[];rewardName=o.reward||'';menu=(await api('/api/menu')).items;if(tab==='loyalty')loy=await api('/api/loyalty');if(tab==='ratings')rat=await api('/api/ratings');if(tab==='reports')rep=await api('/api/reports?days='+days)}
async function showQr(path,title,caption){
  const r=await fetch(path,{headers:{'x-key':key}});if(!r.ok)return;const svg=await r.text();
  const old=document.getElementById('qrm');if(old)old.remove();
  const close=()=>{m.remove();document.body.classList.remove('pq')};
  const img=el('img',{alt:'كود QR',src:'data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svg),style:'width:min(70vw,320px);height:auto'});
  const m=el('div',{id:'qrm',style:'position:fixed;inset:0;background:rgba(11,42,46,.55);display:flex;align-items:center;justify-content:center;padding:16px;z-index:10',onclick:e=>{if(e.target===m)close()}},
    el('div',{class:'card',style:'text-align:center;display:flex;flex-direction:column;align-items:center;gap:10px;max-width:420px'},
      el('h2',{},shop.name),el('strong',{style:'font-size:34px'},title),img,el('p',{style:'margin:0;color:var(--muted)'},caption),
      el('div',{class:'noprint',style:'display:flex;gap:10px'},el('button',{class:'btn',onclick:()=>{document.body.classList.add('pq');window.print()}},'طباعة'),el('button',{class:'btn alt',onclick:close},'إغلاق'))));
  document.body.append(m);
}
let tab='orders',rep=null,loy=null,rat=null,days=7;
const TABS=[['orders','الطلبات'],['menu','المنيو'],['loyalty','الولاء'],['ratings','التقييمات'],['reports','التقارير'],['profile','بيانات المحل']];
let billing=null,payinfo=null;
function claimsBanner(){
  if(!claims.length)return null;
  return el('div',{style:'display:flex;flex-direction:column;gap:8px;margin-bottom:12px'},claims.map(c=>el('div',{style:'display:flex;flex-wrap:wrap;align-items:center;gap:10px;border-radius:14px;padding:12px 14px;background:#FFC93C;color:#0B2A2E;box-shadow:0 6px 18px rgba(11,42,46,.15)'},
    el('div',{style:'flex:1 1 200px;line-height:1.6'},el('strong',{style:'font-size:17px'},'🎁 '+(c.name||'عميل')+' يطلب مكافأته'),el('div',{style:'font-size:14px'},rewardName+' · بطاقة رقم '+c.code+' · '+c.phone)),
    el('button',{class:'btn',onclick:async()=>{const r=await api('/api/loyalty/redeem','POST',{phone:c.phone});if(r.error)alert(r.error);await load();render()}},'تم التسليم'),
    el('button',{class:'btn alt',onclick:async()=>{await api('/api/loyalty/claim/cancel','POST',{phone:c.phone});await load();render()}},'إلغاء'))))}
function billBanner(){
  if(!billing||billing.state==='active')return null;
  const exp=billing.state==='expired';
  return el('div',{style:'display:flex;flex-wrap:wrap;align-items:center;gap:10px;justify-content:space-between;border-radius:14px;padding:12px 14px;margin-bottom:12px;background:'+(exp?'#FDE8E8':'#FFF3CF')+';color:'+(exp?'#7A1F1F':'#5E4200')},
    el('span',{style:'font-weight:600'},exp?'انتهت فترتك التجريبية. اشترك لمتابعة استقبال الطلبات.':'باقي '+billing.days_left+' يوم من تجربتك المجانية'),
    el('button',{class:'btn',onclick:async()=>{tab='profile';await load();render()}},'الاشتراك'));
}
function billCard(){
  if(!billing)return null;const rows=[];
  const st=billing.state==='active'?'مشترك، باقي '+billing.days_left+' يوم':billing.state==='trial'?'تجربة مجانية، باقي '+billing.days_left+' يوم':'انتهت الفترة التجريبية';
  const line=(a,b)=>b?el('div',{style:'display:flex;gap:10px;padding:6px 0;border-top:1px solid var(--line)'},el('span',{style:'color:var(--muted);min-width:90px'},a),el('strong',{dir:'ltr',style:'word-break:break-all;flex:1;text-align:right'},b)):null;
  return el('div',{class:'card',style:'display:flex;flex-direction:column;gap:8px;margin-bottom:12px'},el('h3',{},'الاشتراك'),
    el('p',{style:'margin:0;font-weight:600'},st),
    el('p',{style:'margin:0;color:var(--muted);font-size:14px'},'الاشتراك '+payinfo.price+' ريال شهرياً للمحل. حوّل المبلغ بنكياً واكتب رقم جوال المحل في خانة الملاحظات، ويُفعّل اشتراكك بعد التأكد من التحويل.'),
    payinfo.iban?el('div',{},line('البنك',payinfo.bank),line('اسم الحساب',payinfo.holder),line('الآيبان',payinfo.iban),line('المبلغ',payinfo.price+' ر.س'),line('ملاحظة التحويل',payinfo.ref)):el('p',{style:'margin:0;color:#9b2c2c'},'بيانات التحويل غير مضافة بعد. تواصل معنا لإتمام الاشتراك.'));
}
function render(){
  const app=$('#app');app.replaceChildren();
  app.append(
    el('div',{style:'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin:8px 0 12px'},
      el('h1',{},shop.name),
      el('div',{style:'display:flex;gap:14px;flex-wrap:wrap;font-size:15px'},
        el('a',{href:'/screen/'+shop.slug,target:'_blank'},'شاشة الانتظار'),
        el('a',{href:'/m/'+shop.slug,target:'_blank'},'المنيو للعميل'))),
    billBanner(),claimsBanner(),
    el('div',{style:'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px'},TABS.map(([k,l])=>el('button',{class:'btn '+(tab===k?'':'alt'),onclick:async()=>{tab=k;await load();render()}},l))));
  if(tab==='orders')ordersTab(app);else if(tab==='menu')menuTab(app);else if(tab==='loyalty')loyaltyTab(app);else if(tab==='ratings')ratingsTab(app);else if(tab==='profile')profileTab(app);else reportsTab(app);
}
function ordersTab(app){
  const base=location.origin;
  const item=el('input',{placeholder:'اسم الطلب (اختياري)، مثال: لاتيه'});
  const ph=el('input',{placeholder:'جوال العميل للولاء (اختياري)',inputmode:'tel'});
  const err=el('p',{style:'margin:0;color:#9b2c2c;flex:1 1 100%'});
  const add=async()=>{const r=await api('/api/orders','POST',{item:item.value,phone:ph.value});if(r.error){err.textContent=r.error;return}item.value='';ph.value='';item.focus()};
  item.onkeydown=e=>{if(e.key==='Enter')add()};
  app.append(el('div',{class:'card',style:'display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:16px;background:#E3F4EE'},
    el('div',{style:'flex:1 1 240px'},el('strong',{},'كود المحل (مرة وحدة لكل العملاء)'),
      el('p',{style:'margin:4px 0 0;color:var(--muted);font-size:14px'},'اطبعه وحطه عند الكاشير أو على الطاولات. العميل يمسحه، يشوف المنيو، يطلب، وطلبه يوصلك هنا وتتابعه هو من جواله.')),
    el('button',{class:'btn',onclick:()=>showQr('/api/m/'+shop.slug+'/qr.svg','كود المنيو','امسح الكود بكاميرا الجوال لتشوف المنيو وتطلب')},'اعرض كود المحل')));
  app.append(el('div',{class:'card',style:'display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px'},
    el('div',{style:'flex:2 1 200px'},item),el('div',{style:'flex:1 1 160px'},ph),el('button',{class:'btn',onclick:add},'طلب جديد'),err));
  const groups=[['new','طلبات جديدة'],['preparing','قيد التحضير'],['ready','تم النداء'],['coming','العميل جاي']];
  for(const[st,label]of groups){
    const list=orders.filter(o=>o.status===st);
    app.append(el('h3',{style:'margin:20px 0 8px'},label+' ('+list.length+')'));
    if(!list.length)app.append(el('p',{style:'margin:0;color:var(--muted)'},'لا يوجد'));
    for(const o of list){
      const link=base+'/o/'+o.token;
      app.append(el('div',{class:'card',style:'display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-bottom:10px'},
        el('strong',{style:'font-size:24px;min-width:56px'},'#'+o.number),
        el('span',{style:'flex:1 1 160px;color:var(--muted)'},(o.item||'بدون اسم')+(o.mode_info?' · '+o.mode_info:'')+(o.total?' · '+o.total+' ر.س':'')+(o.pay?' · '+o.pay:'')),
        o.note?el('div',{style:'flex:1 1 100%;background:#FFF6D6;border-radius:10px;padding:8px 10px;font-weight:600'},'ملاحظة: '+o.note):null,
        el('span',{class:'badge '+o.status},label),
        st==='new'?el('button',{class:'btn',onclick:()=>api('/api/orders/'+o.id+'/accept','POST')},'قبول'):null,
        st==='preparing'?el('button',{class:'btn sun',onclick:()=>api('/api/orders/'+o.id+'/ready','POST')},'جاهز'):null,
        st!=='preparing'&&st!=='new'?el('button',{class:'btn',onclick:()=>api('/api/orders/'+o.id+'/done','POST')},'تم التسليم'):null,
        el('button',{class:'btn alt',onclick:()=>showQr('/api/orders/'+o.id+'/qr.svg','#'+o.number,'امسح الكود لمتابعة هذا الطلب')},'كود الطلب'),
        el('button',{class:'btn alt',onclick:async e=>{try{await navigator.clipboard.writeText(link);e.target.textContent='تم النسخ'}catch{prompt('رابط العميل',link)}}},'نسخ الرابط')));
    }
  }
  app.append(el('p',{style:'color:var(--muted);font-size:14px;margin-top:24px'},'الطلبات من المنيو تجي لحالها. أما الطلب اللي تنشئه بنفسك من هنا، فتقدر تعطي العميل كود خاص به عن طريق «كود الطلب»، أو تناديه من شاشة الانتظار.'));
}
function menuTab(app){
  const mn=el('input',{placeholder:'اسم الصنف'}),mp=el('input',{placeholder:'السعر',inputmode:'decimal'}),mc=el('input',{placeholder:'التصنيف (اختياري)'});
  const fi=el('input',{type:'file',accept:'image/*'}),err=el('p',{style:'margin:0;color:#9b2c2c;flex:1 1 100%;font-size:14px'});
  app.append(el('div',{class:'card',style:'display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px'},el('div',{style:'flex:2 1 180px'},mn),el('div',{style:'flex:1 1 100px'},mp),el('div',{style:'flex:1 1 140px'},mc),
    el('label',{style:'flex:1 1 100%;font-size:14px'},'صورة الصنف (اختياري)',fi),
    el('button',{class:'btn',onclick:async()=>{if(!mn.value.trim())return mn.focus();err.textContent='';let image;try{if(fi.files[0])image=await fileToImg(fi.files[0],480)}catch(e){err.textContent='تعذر قراءة الصورة';return}const r=await api('/api/menu','POST',{name:mn.value,price:mp.value,category:mc.value,image});if(r.error)err.textContent=r.error}},'أضف للمنيو'),err));
  if(!menu.length)app.append(el('p',{style:'color:var(--muted)'},'ما أضفت أصناف بعد.'));
  for(const m of menu){
    const pick=el('input',{type:'file',accept:'image/*',style:'display:none'});
    pick.onchange=async()=>{if(!pick.files[0])return;try{const r=await api('/api/menu/'+m.id+'/image','POST',{image:await fileToImg(pick.files[0],480)});if(r.error)alert(r.error)}catch(e){alert('تعذر قراءة الصورة')}};
    const th=m.image?el('img',{src:m.image,alt:'',style:'width:56px;height:56px;object-fit:cover;border-radius:12px'}):el('div',{style:'width:56px;height:56px;border-radius:12px;background:#EDF3F1;display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:12px'},'بدون');
    app.append(el('div',{class:'card',style:'display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-bottom:8px'},th,el('strong',{style:'flex:2 1 140px'},m.name),el('span',{style:'flex:1 1 70px;color:var(--muted)'},m.price+' ر.س'),el('span',{style:'flex:1 1 70px;color:var(--muted)'},m.category||''),
      pick,el('button',{class:'btn alt',onclick:()=>pick.click()},m.image?'غيّر الصورة':'أضف صورة'),m.image?el('button',{class:'btn alt',onclick:()=>api('/api/menu/'+m.id+'/image','POST',{remove:true})},'إزالة الصورة'):null,
      el('button',{class:'btn alt',onclick:()=>api('/api/menu/'+m.id+'/toggle','POST')},m.available?'إيقاف':'تفعيل'),el('button',{class:'btn alt',onclick:()=>api('/api/menu/'+m.id,'DELETE')},'حذف')))}
}
async function fileToImg(f,max){const bm=await createImageBitmap(f),k=Math.min(1,max/Math.max(bm.width,bm.height)),cv=document.createElement('canvas');cv.width=Math.max(1,Math.round(bm.width*k));cv.height=Math.max(1,Math.round(bm.height*k));const cx=cv.getContext('2d');cx.fillStyle='#fff';cx.fillRect(0,0,cv.width,cv.height);cx.drawImage(bm,0,0,cv.width,cv.height);return cv.toDataURL('image/jpeg',0.82)}
let bd=null;
function brandEditor(app){
  if(!bd)bd={color:loy.brand.color||'#0E6B6B',logo:loy.brand.logo,newLogo:null,remove:false,msg:''};
  const prev=el('div',{style:'flex:1 1 280px'}),msg=el('p',{style:'margin:0;color:#9b2c2c;font-size:14px;flex:1 1 100%'},bd.msg);
  const draw=()=>prev.replaceChildren(brandCard({color:bd.color,logo:bd.newLogo||(bd.remove?null:bd.logo),name:shop.name,stamps:3,needed:loy.needed,reward:loy.reward,person:'اسم العميل',order:12,code:101,qr:'data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h3v3H0zM7 0h3v3H7zM0 7h3v3H0zM4 4h2v2H4zM7 7h3v3H7z"/></svg>')}));
  const ci=el('input',{type:'color',value:bd.color,style:'min-height:46px;padding:4px;width:80px'});ci.oninput=()=>{bd.color=ci.value;draw()};
  const fi=el('input',{type:'file',accept:'image/png,image/jpeg,image/webp'});
  fi.onchange=async()=>{const f=fi.files[0];if(!f)return;try{const bm=await createImageBitmap(f),k=Math.min(1,192/Math.max(bm.width,bm.height)),cv=document.createElement('canvas');cv.width=Math.max(1,Math.round(bm.width*k));cv.height=Math.max(1,Math.round(bm.height*k));cv.getContext('2d').drawImage(bm,0,0,cv.width,cv.height);bd.newLogo=cv.toDataURL('image/png');bd.remove=false;msg.textContent='';draw()}catch(e){msg.textContent='تعذر قراءة الصورة. استخدم PNG أو JPG أو WebP.'}};
  const save=el('button',{class:'btn',onclick:async()=>{const r=await api('/api/brand','POST',{color:bd.color,logo:bd.newLogo||undefined,remove_logo:bd.remove});if(r.error){msg.textContent=r.error;return}bd=null;loy=await api('/api/loyalty');render()}},'حفظ الهوية');
  const rm=el('button',{class:'btn alt',onclick:()=>{bd.newLogo=null;bd.remove=true;draw()}},'إزالة الشعار');
  draw();
  app.append(el('div',{class:'card',style:'display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start;margin-bottom:16px'},
    el('div',{style:'flex:1 1 240px;display:flex;flex-direction:column;gap:10px'},el('h3',{},'هوية المحل'),
      el('p',{style:'margin:0;color:var(--muted);font-size:14px'}, 'الشعار واللون يظهرون في بطاقة الولاء وصفحة طلب العميل وإشعار الجوال.'),
      el('label',{style:'font-size:14px'},'لون المحل',ci),el('label',{style:'font-size:14px'},'الشعار (PNG أو JPG)',fi),el('div',{style:'display:flex;gap:8px;flex-wrap:wrap'},save,rm),msg),prev));
}
function loyaltyTab(app){
  if(!loy)return app.append(el('p',{},'جاري التحميل...'));
  brandEditor(app);
  const n=el('input',{value:loy.needed,inputmode:'numeric'}),r=el('input',{value:loy.reward});
  app.append(el('div',{class:'card',style:'display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin-bottom:16px'},
    el('label',{style:'flex:1 1 120px;font-size:14px'},'عدد الأختام للمكافأة',n),el('label',{style:'flex:2 1 200px;font-size:14px'},'المكافأة',r),
    el('button',{class:'btn',onclick:async()=>{await api('/api/loyalty/settings','POST',{needed:n.value,reward:r.value});loy=await api('/api/loyalty');render()}},'حفظ')));
  app.append(el('p',{style:'color:var(--muted);margin:0 0 12px'},'الختم يُضاف تلقائياً لما تسلّم الطلب، بدون أي شي منك. يكفي أن العميل سجّل جواله.'));
  if(!loy.customers.length)app.append(el('p',{style:'color:var(--muted)'},'ما فيه عملاء مسجلين بعد.'));
  const q=el('input',{placeholder:'ابحث برقم البطاقة أو الاسم أو الجوال'}),list=el('div',{});
  const draw=()=>{const t=q.value.trim().toLowerCase();list.replaceChildren(...loy.customers.filter(c=>!t||String(c.code).includes(t)||(c.name||'').toLowerCase().includes(t)||c.phone.includes(t)).map(c=>el('div',{class:'card',style:'display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-bottom:8px'},
    el('div',{style:'flex:1 1 160px'},el('strong',{},c.name||'بدون اسم'),el('div',{style:'direction:ltr;text-align:right;color:var(--muted);font-size:14px'},'+'+c.phone+'  ·  بطاقة '+c.code)),
    el('span',{style:'flex:1 1 120px;color:var(--muted)'},c.stamps+' من '+loy.needed+' أختام'),
    c.rewards>0?el('span',{class:'badge ready'},'مكافآت: '+c.rewards):null,
    c.rewards>0?el('button',{class:'btn sun',onclick:async()=>{await api('/api/loyalty/redeem','POST',{phone:c.phone});loy=await api('/api/loyalty');render()}},'صرف المكافأة'):null)))};
  q.oninput=draw;app.append(q,el('div',{style:'height:10px'}),list);draw();
}
function ratingsTab(app){
  if(!rat)return app.append(el('p',{},'جاري التحميل...'));
  const g=el('input',{value:rat.google_url||'',placeholder:'https://g.page/r/...',dir:'ltr'}),msg=el('p',{style:'margin:0;font-size:14px;flex:1 1 100%;color:#9b2c2c'});
  app.append(el('div',{class:'card',style:'display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin-bottom:16px'},
    el('label',{style:'flex:1 1 260px;font-size:14px'},'رابط تقييم محلك في Google (يظهر للعميل بعد تقييمه)',g),
    el('button',{class:'btn',onclick:async()=>{const r=await api('/api/ratings/settings','POST',{google_url:g.value});if(r.error){msg.textContent=r.error;return}msg.style.color='var(--teal)';msg.textContent='تم الحفظ';rat=await api('/api/ratings')}},'حفظ'),msg,
    el('p',{style:'margin:0;color:var(--muted);font-size:13px;flex:1 1 100%'},'من Google Business Profile ← «اطلب تقييمات» انسخ الرابط. الرابط يظهر لكل العملاء، حسب سياسة Google ما نخفيه عن أصحاب التقييم المنخفض.')));
  const tile=(t,v)=>el('div',{class:'card',style:'flex:1 1 150px'},el('div',{style:'color:var(--muted);font-size:14px'},t),el('strong',{style:'font-size:28px;font-family:Readex Pro,sans-serif'},String(v)));
  app.append(el('div',{style:'display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px'},tile('متوسط التقييم',rat.avg==null?'-':rat.avg+' ★'),tile('عدد التقييمات',rat.count)));
  const mx=Math.max(1,...rat.dist.map(d=>d.count));
  app.append(el('div',{class:'card',style:'margin-bottom:16px'},el('h3',{style:'margin-bottom:8px'},'توزيع النجوم'),
    [...rat.dist].reverse().map(d=>el('div',{style:'display:flex;align-items:center;gap:10px;padding:3px 0'},el('span',{style:'width:36px'},d.stars+' ★'),el('div',{style:'flex:1;background:#EDF3F1;border-radius:6px;height:12px'},el('div',{style:'width:'+Math.round(d.count/mx*100)+'%;background:#0E6B6B;height:12px;border-radius:6px'})),el('strong',{style:'width:30px;text-align:left'},String(d.count))))));
  app.append(el('div',{class:'card'},el('h3',{style:'margin-bottom:8px'},'ملاحظات العملاء'),
    rat.items.length?rat.items.map(i=>el('div',{style:'padding:8px 0;border-top:1px solid var(--line)'},el('strong',{},'طلب #'+i.number+' · '+'★'.repeat(i.rating)),el('span',{style:'color:var(--muted);font-size:13px;margin-inline-start:8px'},i.day),el('p',{style:'margin:4px 0 0'},i.feedback||'بدون ملاحظة'))):el('p',{style:'margin:0;color:var(--muted)'},'ما فيه ملاحظات بعد.')));
}
function reportsTab(app){
  if(!rep)return app.append(el('p',{},'جاري التحميل...'));
  app.append(el('div',{style:'display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:16px'},
    [[7,'7 أيام'],[30,'30 يوم'],[90,'90 يوم'],[365,'سنة']].map(([d,l])=>el('button',{class:'btn '+(days===d?'':'alt'),onclick:async()=>{days=d;rep=await api('/api/reports?days='+d);render()}},l)),
    el('button',{class:'btn alt',style:'margin-inline-start:auto',onclick:async()=>{const r=await fetch('/api/export.csv?days='+days,{headers:{'x-key':key}});const u=URL.createObjectURL(await r.blob());const a=el('a',{href:u,download:'jeet-orders.csv'});document.body.append(a);a.click();a.remove();URL.revokeObjectURL(u)}},'تصدير CSV')));
  const tile=(t,v)=>el('div',{class:'card',style:'flex:1 1 150px'},el('div',{style:'color:var(--muted);font-size:14px'},t),el('strong',{style:'font-size:28px;font-family:Readex Pro,sans-serif'},String(v)));
  const m=v=>v==null?'-':v+' د';
  app.append(el('div',{style:'display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px'},tile('الطلبات',rep.total_orders),tile('تم تسليمها',rep.done_orders),tile('المبيعات (ر.س)',rep.revenue),tile('متوسط التجهيز',m(rep.avg_prep_min)),tile('متوسط وصول العميل',m(rep.avg_come_min)),tile('متوسط التقييم',rep.avg_rating==null?'-':rep.avg_rating+' ★')));
  const max=Math.max(1,...rep.by_day.map(d=>d.count));
  const bars=el('div',{style:'display:flex;align-items:flex-end;gap:'+(rep.by_day.length>60?'1px':'3px')+';height:140px;overflow-x:auto'});
  for(const d of rep.by_day)bars.append(el('div',{title:d.day+': '+d.count+' طلب',style:'flex:1 0 '+(rep.by_day.length>60?'3px':'10px')+';height:'+Math.max(2,Math.round(d.count/max*130))+'px;background:#0E6B6B;border-radius:4px 4px 0 0'}));
  app.append(el('div',{class:'card',style:'margin-bottom:16px'},el('h3',{style:'margin-bottom:12px'},'الطلبات حسب اليوم'),bars));
  app.append(el('div',{class:'card',style:'margin-bottom:16px'},el('h3',{style:'margin-bottom:8px'},'طرق الدفع'),
    el('div',{style:'display:flex;justify-content:space-between;padding:4px 0;color:var(--muted);font-size:14px'},el('span',{},'الطريقة'),el('span',{},'عدد الطلبات · المبيعات (ر.س)')),
    rep.by_pay.length?rep.by_pay.map(t=>el('div',{style:'display:flex;justify-content:space-between;padding:6px 0;border-top:1px solid var(--line)'},el('span',{},t.pay),el('strong',{},t.count+' · '+t.revenue))):el('p',{style:'margin:0;color:var(--muted)'},'ما فيه طلبات بعد.')));
  app.append(el('div',{class:'card'},el('h3',{style:'margin-bottom:8px'},'الأكثر طلباً'),
    rep.top_items.length?rep.top_items.map(t=>el('div',{style:'display:flex;justify-content:space-between;padding:6px 0;border-top:1px solid var(--line)'},el('span',{},t.name),el('strong',{},t.qty))):el('p',{style:'margin:0;color:var(--muted)'},'تظهر الأصناف من طلبات المنيو الإلكتروني.')));
}
boot();
</script></body></html>`;

const ICON_MENU = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3V4z"/><path d="M9 9h6M9 13h6"/></svg>';
const ICON_PIN = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 21s7-6.2 7-11a7 7 0 0 0-14 0c0 4.8 7 11 7 11z"/><circle cx="12" cy="10" r="2.6"/></svg>';
const appleTags = (slug, name) => '<meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="' + esc(String(name).slice(0, 14)) + '"><link rel="apple-touch-icon" href="/logo/' + esc(slug) + '">';
const orderPage = (token, sh) => HEAD('طلبك', '<link rel="manifest" href="/manifest/' + token + '.json">' + (sh ? appleTags(sh.slug, sh.name) : '')) + `
<style>
.led{font-family:'Readex Pro',sans-serif;font-weight:800;font-size:120px;line-height:1.05;letter-spacing:8px;color:transparent;background:radial-gradient(circle at 50% 50%,var(--dot,#FFC93C) 0 46%,transparent 54%) 0 0/6px 6px;-webkit-background-clip:text;background-clip:text;filter:drop-shadow(0 0 7px var(--glow,rgba(255,201,60,.5)))}
#car{scrollbar-width:none}#car::-webkit-scrollbar{display:none}
.sl{flex:0 0 100%;scroll-snap-align:center;min-width:0}
.pill{display:flex;align-items:center;gap:8px;justify-content:center;border:0;border-radius:14px;padding:10px 12px;font-size:14px;width:100%;color:inherit}
.lnk{display:flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;width:100%}
.soc{padding:8px 16px;border-radius:999px;border:1px solid #9CC9BE;background:#fff;color:var(--ink);text-decoration:none;font-size:14px;font-weight:600}
</style>
<div class="wrap" style="max-width:460px;padding:20px 16px 40px">
<div id="hd" style="display:flex;flex-direction:column;align-items:center;gap:8px;margin:8px 0 18px;text-align:center"></div>
<div id="car" style="display:flex;overflow-x:auto;scroll-snap-type:x mandatory;gap:12px;-webkit-overflow-scrolling:touch"></div>
<div id="dots" style="display:flex;justify-content:center;gap:6px;margin:12px 0 16px"></div>
<div id="pushbox" style="margin:0 0 14px"></div>
<div id="rate" style="margin-bottom:14px"></div>
<div id="links" style="display:flex;flex-direction:column;gap:10px"></div>
<div id="soc" style="display:flex;justify-content:center;gap:10px;flex-wrap:wrap;margin:16px 0"></div>
<p style="text-align:center;color:var(--muted);font-size:13px;margin:24px 0 0">يعمل بواسطة <strong>جيت</strong><br><a href="/privacy">الخصوصية</a> · <a href="/terms">الشروط</a></p></div>
<script>
${CARD_JS}
const token=${js(token)};let last=null,ctx=null,rsel=0,rfb='',pv='',nv='',nmv='',soundOn=false;
function beep(){try{ctx=ctx||new (window.AudioContext||window.webkitAudioContext)();[0,.35,.7].forEach(t=>{const o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=880;o.connect(g);g.connect(ctx.destination);g.gain.setValueAtTime(.25,ctx.currentTime+t);g.gain.exponentialRampToValueAtTime(.001,ctx.currentTime+t+.3);o.start(ctx.currentTime+t);o.stop(ctx.currentTime+t+.3)})}catch{}}
const mk=(tag,css,text)=>{const e=document.createElement(tag);if(css)e.style.cssText=css;if(text!=null)e.textContent=text;return e};
const car=document.getElementById('car');
function setDots(){const ds=document.getElementById('dots').children;const i=Math.round(Math.abs(car.scrollLeft)/Math.max(1,car.clientWidth));for(let k=0;k<ds.length;k++){ds[k].style.opacity=k===i?'1':'.3';ds[k].style.width=k===i?'20px':'8px'}}
car.addEventListener('scroll',setDots);
const TXT={new:['تم استلام طلبك','بانتظار قبول المحل...'],preparing:['طلبك قيد التحضير','اجلس براحتك، بننادي عليك.'],ready:['طلبك جاهز!','تعال استلمه من الكاونتر'],coming:['وصل ردك','الكاشير يشوف إنك جاي.'],done:['تم تسليم الطلب','بالعافية!']};
const PROG={new:1,preparing:3,ready:5,coming:5,done:5};
async function load(){
  const r=await fetch('/api/o/'+token).then(r=>r.json());const hd=document.getElementById('hd');
  if(r.error){hd.replaceChildren(mk('h1','','ما لقينا هذا الطلب'));car.replaceChildren();return}
  const sx=car.scrollLeft,BC=r.brand.color||'',RC=BC||'#FFC93C',st=r.order.status,isReady=st==='ready',dark=!isReady;
  if(BC)document.documentElement.style.setProperty('--teal',BC);
  hd.replaceChildren();
  if(r.brand.logo){const i=mk('img','width:68px;height:68px;object-fit:contain;border-radius:20px;background:#fff;padding:4px;box-shadow:0 4px 14px rgba(11,42,46,.12)');i.src=r.brand.logo;i.alt='';hd.append(i)}
  hd.append(mk('h1','font-size:24px',r.shop));
  // الشريحة 1: شاشة الطلب
  const BG=dark?'#0B2A2E':RC,FG=dark?'#FFFFFF':ink(RC),DOT=dark?'#FFC93C':ink(RC);
  const c=mk('div','background:'+BG+';color:'+FG+';border-radius:28px;padding:22px 18px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:10px;box-shadow:0 10px 30px rgba(11,42,46,.18)');
  c.append(mk('span','font-size:14px;opacity:.75','رقم طلبك'));
  const num=mk('div','',String(r.order.number));num.className='led';num.style.setProperty('--dot',DOT);num.style.setProperty('--glow',dark?'rgba(255,201,60,.5)':'transparent');c.append(num);
  const pg=mk('div','display:flex;gap:7px;margin:2px 0');for(let k=0;k<5;k++)pg.append(mk('span','width:9px;height:9px;border-radius:50%;background:'+(k<PROG[st]?DOT:(dark?'rgba(255,255,255,.2)':'rgba(0,0,0,.18)'))));c.append(pg);
  if(isReady){const b=mk('div','');b.className='shake';b.innerHTML=${js(BELL)};c.append(b)}
  c.append(mk('h2','font-size:24px',TXT[st][0]),mk('p','margin:0;opacity:.8',TXT[st][1]));
  if(r.order.pay&&st!=='done')c.append(mk('span','font-size:14px;opacity:.8','الدفع: '+r.order.pay));
  if(st==='done'&&r.menu&&r.menu.count>0){const a=mk('a','width:100%;min-height:56px;border-radius:14px;background:#FFC93C;color:#0B2A2E;font-size:20px;font-weight:600;text-decoration:none','اطلب مرة ثانية');a.href=r.menu.url;a.className='lnk';c.append(a)}
  if(isReady){const btn=mk('button','width:100%;border:0;border-radius:14px;background:'+ink(RC)+';color:'+RC+';font-size:22px;min-height:56px;font-weight:600','جيت');btn.onclick=()=>fetch('/api/o/'+token+'/coming',{method:'POST'});c.append(btn)}
  if(st!=='done'){const pl=mk('button','background:'+(dark?'rgba(255,255,255,.1)':'rgba(0,0,0,.08)'));pl.className='pill';
    const ic=mk('span','display:flex');ic.innerHTML=${js(BELL)}.replace(/width="72" height="72"/,'width="18" height="18"');
    const tx=mk('span','',soundOn?'الرنة مفعّلة، شيل الصامت عشان تسمعها':'اضغط لتفعيل الرنة (وشيل الصامت من جوالك)');
    pl.onclick=()=>{beep();soundOn=true;tx.textContent='الرنة مفعّلة، شيل الصامت عشان تسمعها'};pl.append(ic,tx);c.append(pl)}
  if(isReady&&last!=='ready'){beep();navigator.vibrate&&navigator.vibrate([300,150,300,150,300])}
  const s1=mk('div','');s1.className='sl';s1.append(c);
  // الشريحة 2: بطاقة الولاء
  const s2=mk('div','');s2.className='sl';const lo=r.loyalty;
  if(lo&&lo.card){
    s2.append(brandCard({color:BC,logo:r.brand.logo,name:r.shop,stamps:lo.card.stamps,needed:lo.needed,reward:lo.reward,rewards:lo.card.rewards,person:lo.card.name,order:r.order.number,code:lo.card.code,qr:'/api/o/'+token+'/card.svg'}));
    if(!lo.card.name){const nc=mk('div','margin-top:10px');nc.className='card';const ni=document.createElement('input');ni.placeholder='اسمك (يظهر على البطاقة)';ni.value=nv;ni.oninput=()=>{nv=ni.value};const nm=mk('p','margin:6px 0 0;color:#9b2c2c');const nb=mk('button','margin-top:8px;width:100%','حفظ الاسم');nb.className='btn';nb.onclick=async()=>{const x=await fetch('/api/o/'+token+'/name',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:ni.value})}).then(r=>r.json());if(x.error)nm.textContent=x.error;else{nv='';load()}};nc.append(ni,nb,nm);s2.append(nc)}
    if(lo.card.rewards>0){
      const cl=mk('div','margin-top:12px;display:flex;flex-direction:column;gap:8px');
      cl.append(mk('p','margin:0 4px;font-weight:600','🎁 عندك مكافأة جاهزة: '+lo.reward));
      if(lo.card.claim){cl.append(mk('div','background:#FFF3CF;color:#5E4200;border-radius:14px;padding:12px 14px;font-weight:600','تم إرسال طلبك للكاشير، انتظر يسلّمك مكافأتك.'))}
      else{const cb=mk('button','min-height:56px;border:0;border-radius:16px;background:#FFC93C;color:#0B2A2E;font-size:19px;font-weight:700','استلم مكافأتي');cb.onclick=async()=>{cb.disabled=true;const x=await fetch('/api/o/'+token+'/claim',{method:'POST'}).then(r=>r.json());if(x.error){cb.disabled=false;cb.textContent=x.error}else load()};cl.append(cb)}
      s2.append(cl)}
    else if(lo.card.just)s2.append(mk('div','margin-top:12px;background:#E3F4EE;color:#0B5A4A;border-radius:14px;padding:12px 14px;font-weight:600','تم تسليم مكافأتك 🎉 بالعافية!'));
    if(st!=='done')s2.append(mk('p','margin:8px 4px 0;color:var(--muted);font-size:14px','يُضاف الختم تلقائياً لما يتم تسليم هذا الطلب.'))}
  else if(lo){const cd=mk('div','text-align:right');cd.className='card';
    cd.append(mk('h3','margin-bottom:8px','بطاقة الولاء'),mk('p','margin:0 0 10px',(st==='done'?'سجّل جوالك الحين وناخذ لك ختم هذا الطلب. ':'سجّل جوالك واجمع ختم مع كل طلب. ')+'المكافأة: '+lo.reward));
    const ni2=document.createElement('input');ni2.placeholder='اسمك';ni2.value=nmv;ni2.oninput=()=>{nmv=ni2.value};ni2.style.marginBottom='8px';cd.append(ni2);const inp=document.createElement('input');inp.placeholder='05xxxxxxxx';inp.inputMode='tel';inp.value=pv;inp.oninput=()=>{pv=inp.value};cd.append(inp);
    const msg=mk('p','margin:6px 0 0;color:#9b2c2c');const b=mk('button','margin-top:10px;width:100%','سجّلني');b.className='btn';
    b.onclick=async()=>{const x=await fetch('/api/o/'+token+'/phone',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({phone:inp.value,name:ni2.value})}).then(r=>r.json());if(x.error)msg.textContent=x.error;else{pv='';nmv='';load()}};
    cd.append(b,msg);s2.append(cd)}
  const slides=[s1];if(lo)slides.push(s2);
  // الشريحة 3: التقييم
  const rb=document.getElementById('rate');rb.replaceChildren();
  if(r.rating){const cd=mk('div','');cd.className='card';rb.append(cd);
    if(st!=='done'){cd.append(mk('h3','margin-bottom:6px','قيّم تجربتك'),mk('p','margin:0;color:var(--muted);font-size:14px','يفتح التقييم بعد استلام طلبك.'))}else{
    const add=(t,tag,css)=>{const e=mk(tag,css,t);cd.append(e);return e};
    if(r.rating.value>0){add('شكراً لتقييمك','h3','margin-bottom:6px');add('★'.repeat(r.rating.value)+'☆'.repeat(5-r.rating.value),'div','font-size:26px;color:#E0A100');
      if(r.rating.google){const a=mk('a','margin-top:12px','شاركنا رأيك على Google');a.href=r.rating.google;a.target='_blank';a.rel='noopener';a.className='btn alt lnk';cd.append(a)}}
    else{add('كيف كانت تجربتك؟','h3','margin-bottom:8px');const row=mk('div','display:flex;gap:6px;direction:ltr;justify-content:center');
      for(let n=1;n<=5;n++){const b=mk('button','border:0;background:none;font-size:42px;line-height:1;padding:2px 4px;color:'+(n<=rsel?'#E0A100':'#C9D6D3'),'★');b.setAttribute('aria-label',n+' من 5');b.onclick=()=>{rsel=n;load()};row.append(b)}
      cd.append(row);
      if(rsel>0){const ta=document.createElement('textarea');ta.maxLength=300;ta.rows=3;ta.placeholder=rsel<=3?'وش نقدر نحسّن؟ (اختياري)':'ملاحظتك (اختياري)';ta.value=rfb;ta.oninput=()=>{rfb=ta.value};
        ta.style.cssText='width:100%;margin-top:10px;border:1px solid #9CC9BE;border-radius:12px;padding:10px;font:inherit';cd.append(ta);
        const msg=mk('p','margin:6px 0 0;color:#9b2c2c');const sb=mk('button','width:100%;margin-top:10px','أرسل التقييم');sb.className='btn';
        sb.onclick=async()=>{const x=await fetch('/api/o/'+token+'/rate',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({rating:rsel,feedback:rfb})}).then(r=>r.json());if(x.error)msg.textContent=x.error;else{rsel=0;rfb='';load()}};
        cd.append(sb,msg)}}}}
  car.replaceChildren(...slides);car.style.scrollBehavior='auto';car.scrollLeft=sx;
  const dots=document.getElementById('dots');dots.replaceChildren();if(slides.length>1)for(let k=0;k<slides.length;k++)dots.append(mk('span','height:8px;border-radius:999px;background:var(--teal);transition:width .2s'));setDots();
  // الأزرار والروابط
  const lk=document.getElementById('links');lk.replaceChildren();
  if(r.menu&&r.menu.count>0){const a=mk('a','');a.href=r.menu.url;a.className='btn lnk';a.innerHTML=${js(ICON_MENU)};a.append(mk('span','','المنيو'));lk.append(a)}
  if(r.links&&r.links.map){const a=mk('a','');a.href=r.links.map;a.target='_blank';a.rel='noopener';a.className='btn alt lnk';a.innerHTML=${js(ICON_PIN)};a.append(mk('span','','الخريطة'));lk.append(a)}
  const so=document.getElementById('soc');so.replaceChildren();
  if(r.links)for(const[k,l]of[['instagram','إنستقرام'],['tiktok','تيك توك'],['snapchat','سناب']])if(r.links[k]){const a=mk('a','',l);a.href=r.links[k];a.target='_blank';a.rel='noopener';a.className='soc';so.append(a)}
  last=st;
}
async function subscribePush(){
  const reg=await navigator.serviceWorker.register('/sw.js');await navigator.serviceWorker.ready;
  const k=(await fetch('/api/push/key').then(r=>r.json())).key;
  const raw=Uint8Array.from(atob(k.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
  let sub=await reg.pushManager.getSubscription();
  if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:raw});
  await fetch('/api/o/'+token+'/push',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({subscription:sub.toJSON()})});
}
function pushInit(){
  const box=document.getElementById('pushbox');const note=t=>{const p=document.createElement('p');p.style.cssText='margin:0;color:var(--muted);font-size:14px';p.textContent=t;box.append(p)};
  const ios=/iPhone|iPad/.test(navigator.userAgent);
  if(!('serviceWorker' in navigator)||!('PushManager' in window)||!window.isSecureContext){
    note(ios?'عشان يوصلك إشعار والجوال مقفل: افتح هذه الصفحة في سفاري، اضغط مشاركة، ثم «إضافة إلى الشاشة الرئيسية»، وافتحها من هناك.':'متصفحك لا يدعم الإشعارات والجوال مقفل، خلّ هذه الصفحة مفتوحة.');return}
  if(Notification.permission==='denied'){note('الإشعارات محظورة لهذا الموقع. فعّلها من إعدادات المتصفح.');return}
  if(Notification.permission==='granted'){subscribePush().catch(()=>{});note('إشعارات الجوال مفعّلة.');return}
  const b=document.createElement('button');b.className='btn';b.style.cssText='width:100%';b.textContent='نبّهني على جوالي لما يجهز طلبي';
  b.onclick=async()=>{const r=await Notification.requestPermission();if(r==='granted'){try{await subscribePush();b.remove();note('تم. بيوصلك إشعار لما يجهز طلبك.')}catch(e){note('تعذر تفعيل الإشعارات.')}}else note('ما فُعّلت الإشعارات.')};
  box.append(b);
}
pushInit();
load();new EventSource('/api/events/order/'+token).onmessage=load;
</script></body></html>`;

const findPage = (slug, shopName) => HEAD('طلبك') + `
<div class="wrap" style="padding-top:48px"><div class="card" style="display:flex;flex-direction:column;gap:14px">
<h1 id="t"></h1><p style="margin:0;color:var(--muted)">اكتب رقم طلبك اللي في الفاتورة.</p>
<input id="n" inputmode="numeric" placeholder="رقم الطلب"><button class="btn" id="go">تابع طلبي</button><p id="e" style="margin:0;color:#9b2c2c"></p></div></div>
<script>document.getElementById('t').textContent=${js(shopName)};
document.getElementById('go').onclick=async()=>{const r=await fetch('/api/s/${slug}/find?n='+encodeURIComponent(document.getElementById('n').value)).then(r=>r.json());if(r.token)location.href='/o/'+r.token;else document.getElementById('e').textContent='ما لقينا هذا الرقم اليوم، تأكد منه.'};
</script></body></html>`;

const scanPage = (slug, shopName) => HEAD('طلبك') + `
<div class="wrap" style="padding-top:48px"><div class="card" style="display:flex;flex-direction:column;gap:14px;text-align:center">
<h1 id="t"></h1><p style="margin:0;color:var(--muted)">امسح كود QR اللي عند الكاشير بكاميرا جوالك لمتابعة طلبك.</p>
<a class="btn" style="display:flex;align-items:center;justify-content:center;text-decoration:none" href="/m/${slug}">أو اطلب من المنيو</a></div></div>
<script>document.getElementById('t').textContent=${js(shopName)};</script></body></html>`;

const screenPage = (slug) => HEAD('شاشة الانتظار') + `
<style>body{background:#0B2A2E;color:#fff}.num{font-family:'Readex Pro',sans-serif;font-weight:700;font-size:min(16vw,140px);background:#FFC93C;color:#0B2A2E;border-radius:24px;padding:8px 40px}</style>
<div style="padding:32px"><h1 id="t" style="font-size:36px;margin-bottom:24px"></h1>
<div style="display:flex;gap:40px;flex-wrap:wrap"><div style="flex:2 1 420px"><h2 style="margin-bottom:16px;color:#FFC93C">جاهز للاستلام</h2><div id="ready" style="display:flex;flex-wrap:wrap;gap:16px"></div></div>
<div style="flex:1 1 260px"><h2 style="margin-bottom:16px;color:#C9DADB">قيد التحضير</h2><div id="prep" style="display:flex;flex-wrap:wrap;gap:12px;font-size:32px"></div></div></div>
<button class="btn alt" id="snd" style="margin-top:32px">فعّل الصوت</button></div>
<script>let ctx=null,seen=new Set(),first=true;
function beep(){try{ctx=ctx||new AudioContext();const o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=988;o.connect(g);g.connect(ctx.destination);g.gain.setValueAtTime(.3,ctx.currentTime);g.gain.exponentialRampToValueAtTime(.001,ctx.currentTime+.6);o.start();o.stop(ctx.currentTime+.6)}catch{}}
document.getElementById('snd').onclick=function(){beep();this.remove()};
async function load(){const r=await fetch('/api/screen/${slug}').then(r=>r.json());document.getElementById('t').textContent=r.shop;
const R=document.getElementById('ready'),P=document.getElementById('prep');R.replaceChildren();P.replaceChildren();let fresh=false;
for(const o of r.orders){const d=document.createElement('div');d.textContent=o.number;if(o.status==='preparing'){d.style.cssText='opacity:.8;padding:4px 14px;border:1px solid #4F7A80;border-radius:12px';P.append(d)}else{d.className='num';R.append(d);if(!seen.has(o.id)){seen.add(o.id);fresh=true}}}
if(fresh&&!first)beep();first=false}
load();new EventSource('/api/events/screen/${slug}').onmessage=load;
</script></body></html>`;


const CONTACT = process.env.CONTACT_INFO || '';
const legalPage = (title, sections) => HEAD(title) + '<div class="wrap" style="max-width:720px;padding:24px 16px 48px"><h1 style="margin:8px 0 4px">' + title + '</h1><p style="color:var(--muted);margin:0 0 18px">آخر تحديث: ' + LEGAL_DATE + '</p>' +
  sections.map(([h, t]) => '<div class="card" style="margin-bottom:12px"><h3 style="margin-bottom:6px">' + h + '</h3>' + t.map((x) => '<p style="margin:0 0 8px;line-height:1.8">' + x + '</p>').join('') + '</div>').join('') +
  '<p style="text-align:center"><a href="/privacy">سياسة الخصوصية</a> · <a href="/terms">شروط الاستخدام</a></p></div></body></html>';
const LEGAL_DATE = '28 نوفمبر 2026';
const privacyPage = () => legalPage('سياسة الخصوصية', [
  ['من نحن', ['«جيت» خدمة تساعد المقاهي والمطاعم على استقبال الطلبات ونداء العملاء وتتبّع حالة الطلب وبطاقة الولاء.', 'بالنسبة لبيانات عملاء المحل (أرقام الجوال والطلبات)، المحل هو الجهة المسؤولة عن استخدامها، و«جيت» تعالجها نيابةً عنه لتشغيل الخدمة فقط.'].concat(CONTACT ? ['للتواصل: ' + CONTACT] : [])],
  ['البيانات التي نجمعها', ['<strong>من المحل:</strong> اسم المحل، رقم السجل التجاري، رقم الجوال، العنوان، عدد الفروع، رابط الخريطة وحسابات التواصل، وكلمة المرور (نخزّنها مشفّرة ولا نستطيع قراءتها).', '<strong>من العميل:</strong> محتوى الطلب والملاحظات وطريقة الدفع المختارة، وبيانات السيارة إن اختار الاستلام من السيارة (الاسم واللون ورقم اللوحة)، وتقييمه وتعليقه. رقم الجوال اختياري ويُطلب فقط لبطاقة الولاء.', '<strong>تقنياً:</strong> عنوان الشبكة (IP) لمنع الإساءة وتحديد عدد المحاولات، واشتراك الإشعارات إن فعّله العميل.']],
  ['كيف نستخدمها', ['لتشغيل الطلبات ونداء العميل، وإضافة الأختام وصرف المكافآت، وعرض التقارير للمحل، وحماية الخدمة من الإساءة.', 'لا نبيع البيانات، ولا نستخدمها للإعلانات، ولا نرسل رسائل تسويقية للعملاء.']],
  ['المدفوعات', ['لا نستقبل مدفوعات ولا نخزّن بيانات بطاقات. الدفع يتم مباشرة بين العميل والمحل عند الاستلام.']],
  ['المشاركة', ['بيانات العميل (الطلبات والجوال) يراها المحل الذي طلب منه فقط. ولا نشاركها مع أطراف أخرى إلا إذا طُلب ذلك نظاماً من جهة مختصة.', 'تُستضاف الخدمة لدى مزود استضافة سحابي (Render)، وقد تُخزَّن البيانات على خوادم خارج المملكة.']],
  ['الاحتفاظ والحذف', ['نحتفظ بالبيانات ما دام حساب المحل نشطاً. يمكن للعميل أو المحل طلب حذف أي بيانات شخصية بالتواصل معنا، وننفذ الطلب خلال مدة معقولة.']],
  ['حقوقك', ['لك حق معرفة بياناتك الشخصية وتصحيحها وطلب حذفها، وسحب موافقتك على استخدام رقم جوالك في بطاقة الولاء في أي وقت، وفق نظام حماية البيانات الشخصية في المملكة العربية السعودية.']],
  ['الأمان', ['نستخدم اتصالاً مشفّراً وتشفير كلمات المرور وحدّاً لمحاولات الدخول. ولا يوجد نظام آمن بالكامل، ونعمل على تحسين الحماية باستمرار.']],
  ['التعديلات', ['قد نحدّث هذه السياسة، وسيظهر تاريخ آخر تحديث أعلى الصفحة.']],
]);
const termsPage = () => legalPage('شروط الاستخدام', [
  ['القبول', ['باستخدامك «جيت» أو تسجيل محلك فيها، فأنت توافق على هذه الشروط وعلى سياسة الخصوصية.']],
  ['الخدمة', ['«جيت» أداة لإدارة الطلبات ونداء العملاء وبطاقة الولاء. نقدمها كما هي، وقد تتوقف أو تتأخر أحياناً لأسباب تقنية، ولا نضمن خلوها من الأخطاء أو استمرارها دون انقطاع.']],
  ['مسؤوليات المحل', ['صحة بيانات التسجيل (ومنها السجل التجاري)، وحماية كلمة المرور وعدم مشاركتها.', 'الأصناف والأسعار والصور وجودة المنتجات وتنفيذ الطلبات وتسليمها واسترجاع المبالغ، فالعلاقة في البيع بين المحل وعميله مباشرة، و«جيت» ليست طرفاً فيها.', 'الحصول على موافقة العميل على استخدام رقم جوال بطاقة الولاء، وعدم استخدامه في أغراض أخرى كالتسويق دون موافقته.', 'الالتزام بالأنظمة المعمول بها في المملكة، ومنها أنظمة التجارة الإلكترونية وحماية المستهلك وحماية البيانات الشخصية.']],
  ['الاستخدام المحظور', ['إدخال بيانات كاذبة أو منتحلة، أو محاولة اختراق الخدمة أو تعطيلها، أو استخدامها لأي نشاط مخالف للنظام، أو إرسال محتوى مسيء أو مضلل (ومنه تقييمات وهمية).']],
  ['التقييمات', ['تقييمات العملاء تعبّر عن رأيهم. لا يجوز للمحل التأثير عليها أو إخفاء الروابط بناءً على درجة التقييم بما يخالف سياسات Google.']],
  ['الإيقاف', ['يحق لنا إيقاف أي حساب يخالف هذه الشروط أو يسيء استخدام الخدمة، ويحق للمحل التوقف عن الاستخدام في أي وقت.']],
  ['حدود المسؤولية', ['لا نتحمل مسؤولية الخسائر غير المباشرة أو فقدان الأرباح أو البيانات الناتجة عن استخدام الخدمة أو توقفها، إلا بالقدر الذي يفرضه النظام.', 'ننصح المحل بالاحتفاظ بنسخة من تقاريره المهمة (يمكن تنزيلها من تبويب التقارير).']],
  ['الأسعار', ['الخدمة مجانية في مرحلتها التجريبية. وإن طُبّقت رسوم لاحقاً فسنعلن عنها قبل تطبيقها بوقت كافٍ.']],
  ['النظام الواجب التطبيق', ['تخضع هذه الشروط لأنظمة المملكة العربية السعودية، وتختص جهاتها القضائية بالنظر في أي نزاع.']],
].concat(CONTACT ? [['التواصل', [CONTACT]]] : []));

const ownerPage = () => HEAD('لوحة المشرف') + `
<div class="wrap" style="max-width:980px"><h1 style="margin:8px 0 12px">لوحة المشرف</h1>
<div class="card" id="lg" style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px"><input id="k" type="password" placeholder="مفتاح المشرف" style="flex:1 1 220px"><button class="btn" id="go">دخول</button><p id="e" style="margin:0;color:#9b2c2c;flex:1 1 100%"></p></div>
<div id="out"></div></div>
<script>
const E=(t,s,x)=>{const e=document.createElement(t);if(s)e.style.cssText=s;if(x!=null)e.textContent=x;return e};
const dt=ms=>ms?new Date(ms).toLocaleString('ar-SA',{timeZone:'Asia/Riyadh',dateStyle:'medium',timeStyle:'short'}):'-';
async function go(){const k=document.getElementById('k').value||sessionStorage.getItem('ok')||'';const r=await fetch('/api/owner/shops',{headers:{'x-owner-key':k}});
if(!r.ok){document.getElementById('e').textContent='المفتاح غير صحيح';sessionStorage.removeItem('ok');return}
sessionStorage.setItem('ok',k);document.getElementById('lg').style.display='none';const d=await r.json();const o=document.getElementById('out');o.replaceChildren();
o.append(E('p','color:var(--muted)','عدد المحلات: '+d.shops.length+' | إجمالي أرقام العملاء: '+d.shops.reduce((a,x)=>a+x.customers_count,0)));
for(const s of d.shops){const c=E('div','margin-bottom:12px');c.className='card';
c.append(E('h3','margin-bottom:6px',s.name));
const rows=[['السجل التجاري',s.cr_number],['الجوال',s.owner_phone],['العنوان',s.address],['عدد الفروع',s.branches],['تاريخ التسجيل',dt(s.created_at)],['الاشتراك',({trial:'تجربة',active:'مشترك',expired:'منتهي'})[s.billing.state]+' - باقي '+s.billing.days_left+' يوم'],['أرقام العملاء المسجلة',s.customers_count],['عدد الطلبات',s.orders_count],['إنستقرام',s.instagram||'-'],['تيك توك',s.tiktok||'-'],['سناب',s.snapchat||'-'],['الخريطة',s.map_url||'-'],['آخر طلب',dt(s.last_order)],['رابط المنيو','/m/'+s.slug]];
for(const[a,b]of rows){const r=E('div','display:flex;gap:10px;padding:4px 0;border-top:1px solid var(--line)');const v=E('span','flex:1;word-break:break-word',String(b));v.dir='auto';r.append(E('span','flex:0 0 120px;color:var(--muted)',a),v);c.append(r)}
const rr=E('div','display:flex;gap:8px;margin-top:8px');const pi=E('input','flex:1');pi.placeholder='كلمة مرور جديدة للمحل';const pb=E('button','','تعيين');pb.className='btn alt';const pm=E('span','color:var(--teal);align-self:center');
pb.onclick=async()=>{const x=await fetch('/api/owner/reset',{method:'POST',headers:{'content-type':'application/json','x-owner-key':sessionStorage.getItem('ok')},body:JSON.stringify({slug:s.slug,password:pi.value})}).then(r=>r.json());pm.textContent=x.error||'تم التعيين';if(!x.error)pi.value=''};
rr.append(pi,pb,pm);c.append(rr);
const br=E('div','display:flex;gap:8px;margin-top:8px;flex-wrap:wrap');const bm=E('span','color:var(--teal);align-self:center');
for(const[d,l]of[[30,'تفعيل اشتراك 30 يوم'],[7,'تمديد 7 أيام']]){const bb=E('button','',l);bb.className='btn alt';bb.onclick=async()=>{const x=await fetch('/api/owner/activate',{method:'POST',headers:{'content-type':'application/json','x-owner-key':sessionStorage.getItem('ok')},body:JSON.stringify({slug:s.slug,days:d})}).then(r=>r.json());bm.textContent=x.error||('تم، باقي '+x.billing.days_left+' يوم')};br.append(bb)}
br.append(bm);c.append(br);o.append(c)}}
document.getElementById('go').onclick=go;document.getElementById('k').onkeydown=e=>{if(e.key==='Enter')go()};
if(sessionStorage.getItem('ok'))go();
</script></body></html>`;

const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
let LANDING = '';
try { LANDING = require('node:fs').readFileSync(require('node:path').join(__dirname, 'landing.html'), 'utf8'); } catch { /* بدون صفحة تعريفية */ }
const homePage = () => HEAD('جيت') + `<div class="wrap" style="padding-top:60px"><div class="card" style="display:flex;flex-direction:column;gap:14px"><h1>جيت</h1><p style="margin:0;color:var(--muted)">نظام نداء العملاء من جوالهم.</p><a class="btn" style="display:flex;align-items:center;justify-content:center;text-decoration:none" href="/admin">لوحة الكاشير</a></div></div></body></html>`;

const inkHex = (c) => { const m = /^#([0-9a-f]{6})$/i.exec(c || ''); if (!m) return '#FFFFFF'; const n = parseInt(m[1], 16); const l = (0.299 * (n >> 16) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) / 255; return l > 0.62 ? '#0B2A2E' : '#FFFFFF'; };
const welSSR = (slug, sh) => {
  const C = (sh && /^#[0-9a-f]{6}$/i.test(sh.brand_color || '')) ? sh.brand_color : '#0E6B6B', F = inkHex(C);
  const nm = sh ? esc(sh.name) : '', msg = esc((sh && sh.welcome) || 'اختر أصنافك وأرسل طلبك، وننادي عليك لما يجهز.');
  const logo = sh && sh.logo ? '/logo/' + slug + '?v=' + sh.brand_v : '';
  return { C, F, nm, msg, logo, init: esc(sh ? String(sh.name).trim().charAt(0) : '') };
};
const menuPage = (slug, sh, W = welSSR(slug, sh)) => HEAD('المنيو', '<link rel="manifest" href="/manifest/shop/' + slug + '.json"><meta name="theme-color" content="' + welSSR(slug, sh).C + '">' + (sh ? appleTags(sh.slug, sh.name) : '')) + `
<style>
body{background:#F7FBF9}
.hero{border-radius:0 0 30px 30px;padding:26px 18px 28px;display:flex;align-items:center;gap:14px;box-shadow:0 10px 30px rgba(11,42,46,.14)}
.cats{position:sticky;top:0;z-index:5;background:rgba(247,251,249,.96);backdrop-filter:blur(6px);display:flex;gap:8px;overflow-x:auto;padding:12px 16px;scrollbar-width:none}
.cats::-webkit-scrollbar{display:none}
.chip{flex:0 0 auto;border:1px solid #9CC9BE;background:#fff;color:var(--ink);border-radius:999px;min-height:40px;padding:0 18px;font-weight:600;font-size:15px}
.sec{scroll-margin-top:64px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
@media(min-width:640px){.grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
.pc{background:#fff;border:1px solid var(--line);border-radius:22px;overflow:hidden;display:flex;flex-direction:column;box-shadow:0 6px 18px rgba(11,42,46,.06)}
.pimg{aspect-ratio:1/1;width:100%;object-fit:cover;display:block;background:#E3F4EE}
.ph{aspect-ratio:1/1;display:flex;align-items:center;justify-content:center;background:linear-gradient(160deg,#E3F4EE,#CFE8DF)}
.pb{padding:12px 12px 14px;display:flex;flex-direction:column;gap:8px;flex:1}
.pn{font-weight:600;font-size:16px;line-height:1.4;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.pr{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-top:auto}.pr strong:first-child{white-space:nowrap}
.round{width:40px;height:40px;border:0;border-radius:50%;font-size:24px;line-height:1;display:flex;align-items:center;justify-content:center;font-weight:600}
.step{display:flex;align-items:center;gap:6px;background:#EDF3F1;border-radius:999px;padding:3px}
.step .round{width:34px;height:34px;font-size:20px}
.dim{background:#fff;color:var(--ink);border:1px solid #9CC9BE}
#cartbar{position:fixed;inset:auto 0 0 0;padding:10px 16px calc(10px + env(safe-area-inset-bottom));background:linear-gradient(180deg,rgba(247,251,249,0),#F7FBF9 40%);display:none;z-index:6}
#cartbtn{width:100%;max-width:760px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;border:0;border-radius:18px;min-height:58px;padding:0 20px;font-size:18px;font-weight:600;box-shadow:0 10px 26px rgba(11,42,46,.25)}
#ov{position:fixed;inset:0;background:rgba(11,42,46,.5);display:none;z-index:10;align-items:flex-end;justify-content:center}
.sheet{background:#fff;width:100%;max-width:640px;max-height:90vh;overflow:auto;border-radius:26px 26px 0 0;padding:18px 18px calc(22px + env(safe-area-inset-bottom));display:flex;flex-direction:column;gap:14px}
.sheet h2{font-size:22px}.lbl{font-size:14px;font-weight:600;color:var(--muted)}
.opt{border:1px solid #9CC9BE;background:#fff;color:var(--ink);border-radius:14px;min-height:46px;padding:0 16px;font-weight:600}
.sheet textarea{width:100%;border:1px solid #9CC9BE;border-radius:12px;padding:10px;font:inherit}
.line{display:flex;align-items:center;gap:10px;border-top:1px solid var(--line);padding:10px 0}
#wel{display:none;position:fixed;inset:0;z-index:20;flex-direction:column;align-items:center;justify-content:space-between;padding:0 24px;text-align:center;overflow:hidden;transition:opacity .35s,transform .35s}
#wel.out{opacity:0;transform:scale(1.04);pointer-events:none}
#wel i.b1,#wel i.b2{position:absolute;border-radius:50%;background:currentColor;opacity:.09;pointer-events:none}
#wel i.b1{width:340px;height:340px;top:-120px;left:-110px}#wel i.b2{width:420px;height:420px;bottom:-190px;right:-150px}
.wbox{position:relative;flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;max-width:380px;padding-top:env(safe-area-inset-top)}
.wlogo{width:128px;height:128px;border-radius:38px;background:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 0 0 10px rgba(255,255,255,.16),0 18px 44px rgba(0,0,0,.25);margin-bottom:10px;overflow:hidden}
.wlogo img{width:100%;height:100%;object-fit:contain;padding:12px;display:none}.wlogo span{font-size:54px;font-weight:700;display:none}
.wk{margin:0;font-size:15px;letter-spacing:.5px;opacity:.8}
#welName{margin:0;font-size:36px;line-height:1.3}
.wline{display:block;width:54px;height:4px;border-radius:4px;background:currentColor;opacity:.55;margin:4px 0}
#welMsg{margin:0;font-size:19px;line-height:1.9;opacity:.95;white-space:pre-line}
.wchips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin-top:14px}
.wchips span{font-size:13px;font-weight:600;padding:6px 14px;border-radius:999px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.28)}
.wfoot{position:relative;width:100%;max-width:380px;padding-bottom:calc(26px + env(safe-area-inset-bottom));display:flex;flex-direction:column;align-items:center;gap:12px}
#welGo{width:100%;min-height:60px;border:0;border-radius:20px;font-size:20px;font-weight:700;font-family:inherit;box-shadow:0 12px 28px rgba(0,0,0,.28)}
#welGo:active{transform:scale(.98)}
.wfoot p{margin:0;font-size:12px;opacity:.65}
@keyframes wup{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
.wbox>*,.wfoot>*{animation:wup .6s both}.wbox>:nth-child(2){animation-delay:.08s}.wbox>:nth-child(3){animation-delay:.14s}.wbox>:nth-child(4){animation-delay:.2s}.wbox>:nth-child(5){animation-delay:.26s}.wbox>:nth-child(6){animation-delay:.32s}.wfoot>:first-child{animation-delay:.4s}
@media(prefers-reduced-motion:reduce){.wbox>*,.wfoot>*{animation:none}#wel{transition:none}}
</style>
<div id="wel" style="display:flex;background:linear-gradient(165deg,${W.C} 0%,${W.C} 55%,color-mix(in srgb,${W.C} 78%,#000) 100%);color:${W.F}"><i class="b1"></i><i class="b2"></i>
<div class="wbox"><div class="wlogo" id="welLogoBox">${W.logo ? '<img id="welLogo" alt="" src="' + W.logo + '" style="display:block">' : '<img id="welLogo" alt=""><span id="welInit" style="display:block;color:' + W.C + '">' + W.init + '</span>'}</div>
<p class="wk">أهلاً وسهلاً</p><h1 id="welName">${W.nm}</h1><i class="wline"></i>
<p id="welMsg">${W.msg}</p>
<div class="wchips"><span>اطلب من جوالك</span><span>إشعار عند الجاهزية</span><span>بطاقة ولاء</span></div></div>
<div class="wfoot"><button id="welGo" style="background:${W.F};color:${W.C}">ابدأ الطلب  ←</button><p>يعمل بواسطة جيت</p></div></div>
<script>try{if(sessionStorage.getItem('jeetWel_'+${js(slug)})){document.getElementById('wel').style.display='none'}else{document.body.style.overflow='hidden'}}catch(e){}</script>
<div class="hero" id="hero"><div style="min-width:0"><h1 id="t" style="font-size:26px"></h1><p id="sub" style="margin:4px 0 0;opacity:.9;font-size:15px">اختر أصنافك وأرسل طلبك، وبننادي عليك لما يجهز.</p></div></div>
<div id="inst" style="display:none;margin:14px 16px 0;max-width:728px;align-items:center;gap:10px;background:#FFF3CF;color:#5E4200;border-radius:16px;padding:12px 14px;font-size:15px;line-height:1.6;box-sizing:border-box"><span id="insttx" style="flex:1"></span><button id="instgo" class="opt" style="display:none;min-height:40px">تثبيت</button><button id="instx" class="opt" aria-label="إخفاء" style="width:40px;min-height:40px;padding:0">×</button></div>
<div class="cats" id="cats" style="display:none"></div>
<div style="max-width:760px;margin:0 auto;padding:14px 16px 140px" id="list"></div>
<div id="cartbar"><button id="cartbtn"></button></div>
<div id="ov"><div class="sheet" role="dialog" aria-label="طلبك">
<div style="display:flex;justify-content:space-between;align-items:center"><h2>طلبك</h2><button class="opt" id="close" aria-label="إغلاق" style="width:46px;padding:0">×</button></div>
<div id="lines"></div>
<div class="lbl">طريقة الاستلام</div><div style="display:flex;gap:8px;flex-wrap:wrap" id="modes"></div>
<input id="info" placeholder="" style="display:none">
<div id="carf" style="display:none;flex-direction:column;gap:8px"><input id="cn" maxlength="30" placeholder="اسم السيارة (مثل: كامري)"><input id="cc" maxlength="20" placeholder="لون السيارة (مثل: أبيض)"><input id="cp" maxlength="12" placeholder="رقم اللوحة (مثل: أ ب ج 1234)"></div>
<div class="lbl">طريقة الدفع</div><div style="display:flex;gap:8px;flex-wrap:wrap" id="pays"></div>
<p style="margin:0;font-size:14px;background:#FFF3CF;color:#5E4200;border-radius:10px;padding:8px 12px">الدفع عند استلام طلبك من المحل، وما يُسحب منك أي مبلغ الحين.</p>
<textarea id="nt" maxlength="150" rows="2" placeholder="ملاحظات على الطلب (مثل: بدون سكر) - اختياري"></textarea>
<input id="ph" inputmode="tel" placeholder="جوالك لبطاقة الولاء (اختياري)">
<button class="btn" id="send" style="min-height:54px;font-size:18px"></button><p id="err" style="margin:0;color:#9b2c2c"></p>
<p style="margin:0;font-size:12px;color:var(--muted)">بإرسال الطلب (ورقم جوالك إن كتبته) توافق على <a href="/privacy">سياسة الخصوصية</a>.</p></div></div>
<script>
${CARD_JS}
const slug=${js(slug)};const cart={};let items=[],mode='pickup',pay='',BC='#0E6B6B',FG='#FFFFFF';
const PAYS={cash:'كاش',card:'بطاقة / مدى',applepay:'Apple Pay'};
const MODES={pickup:['استلام من المحل',''],car:['من السيارة','وصف السيارة ولونها'],table:['على الطاولة','رقم الطاولة']};
const CUP=${js('<svg width="54" height="54" viewBox="0 0 48 56" aria-hidden="true"><rect x="7" y="3" width="34" height="8" rx="3" fill="#0E6B6B" opacity=".35"/><path d="M10 11h28l-4 41a3 3 0 0 1-3 3H17a3 3 0 0 1-3-3z" fill="#0E6B6B" opacity=".22"/></svg>')};
const E=(t,s,x)=>{const e=document.createElement(t);if(s)e.style.cssText=s;if(x!=null)e.textContent=x;return e};
const $=id=>document.getElementById(id);
async function init(){
  const r=await fetch('/api/m/'+slug).then(r=>r.json());if(r.error){document.body.textContent='المنيو غير موجود';return}
  BC=r.brand.color||'#0E6B6B';FG=ink(BC);document.documentElement.style.setProperty('--teal',BC);
  const hero=$('hero');hero.style.background=BC;hero.style.color=FG;$('t').textContent=r.shop;
  if(r.brand.logo){const i=E('img','width:68px;height:68px;object-fit:contain;border-radius:20px;background:#fff;padding:4px;flex:none');i.src=r.brand.logo;i.alt='';hero.prepend(i)}
  welcome(r);
  items=r.items||[];
  const cb=$('cartbtn');cb.style.background=BC;cb.style.color=FG;cb.onclick=openSheet;
  $('close').onclick=closeSheet;$('ov').onclick=e=>{if(e.target===$('ov'))closeSheet()};
  const md=$('modes');for(const k in MODES){const b=E('button','',MODES[k][0]);b.className='opt';b.onclick=()=>{mode=k;modes()};b.dataset.k=k;md.append(b)}modes();
  const pd=$('pays');for(const k in PAYS){const b=E('button','',PAYS[k]);b.className='opt';b.onclick=()=>{pay=k;pays()};b.dataset.k=k;pd.append(b)}pays();
  $('send').onclick=send;draw();installBanner()}
function welcome(r){
  const w=$('wel');if(w.style.display==='none')return;
  w.style.background='linear-gradient(165deg,'+BC+' 0%,'+BC+' 55%,color-mix(in srgb,'+BC+' 78%,#000) 100%)';w.style.color=FG;
  if(r.brand.logo){const l=$('welLogo');l.src=r.brand.logo;l.style.display='block'}
  $('welName').textContent=r.shop;$('welMsg').textContent=r.welcome||'اختر أصنافك وأرسل طلبك، وننادي عليك لما يجهز.';
  const g=$('welGo');g.style.background=FG;g.style.color=BC}
function closeWel(){const w=$('wel');w.classList.add('out');document.body.style.overflow='';try{sessionStorage.setItem('jeetWel_'+slug,'1')}catch(e){}setTimeout(()=>{w.style.display='none'},380)}
$('welGo').onclick=closeWel;
let deferredInstall=null;
function installBanner(){
  const standalone=window.navigator.standalone||(window.matchMedia&&matchMedia('(display-mode: standalone)').matches);if(standalone)return;
  try{if(localStorage.getItem('jeetInst'))return}catch(e){}
  const box=$('inst'),tx=$('insttx'),go=$('instgo');
  $('instx').onclick=()=>{box.style.display='none';try{localStorage.setItem('jeetInst','1')}catch(e){}};
  if(/iPhone|iPad/.test(navigator.userAgent)){tx.textContent='ثبّت المنيو على شاشتك لتصلك إشعارات طلبك: اضغط زر المشاركة، ثم «إضافة إلى الشاشة الرئيسية».';box.style.display='flex';return}
  window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();deferredInstall=e;tx.textContent='ثبّت المنيو على شاشتك لتصلك إشعارات طلبك.';go.style.display='block';go.onclick=async()=>{deferredInstall.prompt();try{await deferredInstall.userChoice}catch(x){}box.style.display='none'};box.style.display='flex'})}
function pays(){for(const b of document.querySelectorAll('#pays button')){const on=b.dataset.k===pay;b.style.background=on?'#FFC93C':'#fff'}}
function modes(){const i=$('info');for(const b of document.querySelectorAll('#modes button')){b.style.background=b.dataset.k===mode?'#FFC93C':'#fff'}
  i.style.display=(mode==='pickup'||mode==='car')?'none':'block';i.placeholder=MODES[mode][1];$('carf').style.display=mode==='car'?'flex':'none'}
const total=()=>items.reduce((s,m)=>s+(cart[m.id]||0)*m.price,0);
const count=()=>Object.values(cart).reduce((a,b)=>a+b,0);
function setQty(id,q){cart[id]=Math.max(0,Math.min(20,q));draw();if($('ov').style.display==='flex')drawLines()}
function stepper(m,sz){const q=cart[m.id]||0;
  if(!q){const b=E('button','background:'+BC+';color:'+FG,'+');b.className='round';b.setAttribute('aria-label','إضافة '+m.name);b.onclick=()=>setQty(m.id,1);return b}
  const w=E('div','');w.className='step';
  const mi=E('button','','−');mi.className='round dim';mi.setAttribute('aria-label','إنقاص '+m.name);mi.onclick=()=>setQty(m.id,q-1);
  const pl=E('button','background:'+BC+';color:'+FG,'+');pl.className='round';pl.setAttribute('aria-label','زيادة '+m.name);pl.onclick=()=>setQty(m.id,q+1);
  w.append(pl,E('strong','min-width:20px;text-align:center',String(q)),mi);return w}
function draw(){
  const L=$('list');L.replaceChildren();const C=$('cats');C.replaceChildren();
  if(!items.length){L.append(E('p','color:var(--muted);text-align:center;padding:40px 0','المنيو فاضي حالياً.'))}
  const groups=[];for(const m of items){const c=m.category||'الأصناف';let g=groups.find(x=>x.c===c);if(!g){g={c,list:[]};groups.push(g)}g.list.push(m)}
  groups.forEach((g,gi)=>{
    const sec=E('section','margin-bottom:22px');sec.className='sec';sec.id='cat-'+gi;
    sec.append(E('h2','font-size:21px;margin:6px 2px 12px',g.c));
    const grid=E('div','');grid.className='grid';
    for(const m of g.list){const card=E('div','');card.className='pc';
      if(m.image){const im=E('img','');im.className='pimg';im.src=m.image;im.alt='';im.loading='lazy';card.append(im)}
      else{const ph=E('div','');ph.className='ph';ph.innerHTML=CUP;card.append(ph)}
      const pb=E('div','');pb.className='pb';pb.append(E('div','','')),pb.firstChild.className='pn',pb.firstChild.textContent=m.name;
      const pr=E('div','');pr.className='pr';pr.append(E('strong','font-size:17px',m.price+' ر.س'),stepper(m));pb.append(pr);card.append(pb);grid.append(card)}
    sec.append(grid);L.append(sec);
    if(groups.length>1){const ch=E('button','',g.c);ch.className='chip';ch.onclick=()=>sec.scrollIntoView({behavior:'smooth',block:'start'});C.append(ch)}});
  C.style.display=groups.length>1?'flex':'none';
  const n=count();$('cartbar').style.display=n?'block':'none';
  const cb=$('cartbtn');cb.replaceChildren(E('span','','عرض الطلب ('+n+')'),E('span','',total()+' ر.س'));
  $('send').textContent='أرسل الطلب · '+total()+' ر.س'}
function drawLines(){const L=$('lines');L.replaceChildren();
  for(const m of items){const q=cart[m.id]||0;if(!q)continue;const r=E('div','');r.className='line';
    r.append(E('div','flex:1;min-width:0',m.name),E('strong','',(q*m.price)+' ر.س'),stepper(m));L.append(r)}
  if(!count())closeSheet()}
function openSheet(){drawLines();$('ov').style.display='flex';document.body.style.overflow='hidden'}
function closeSheet(){$('ov').style.display='none';document.body.style.overflow=''}
async function send(){const err=$('err');err.textContent='';
  const standalone=window.navigator.standalone||(window.matchMedia&&matchMedia('(display-mode: standalone)').matches);
  let permP=null;if(standalone&&('Notification' in window)&&Notification.permission==='default'){try{permP=Notification.requestPermission()}catch(e){}}
  const lines=Object.entries(cart).filter(e=>e[1]>0).map(e=>({id:+e[0],qty:e[1]}));
  const car={name:$('cn').value.trim(),color:$('cc').value.trim(),plate:$('cp').value.trim()};
  if(mode==='car'&&!(car.name&&car.color&&car.plate)){err.textContent='اكتب اسم السيارة ولونها ورقم اللوحة';return}
  const info=$('info').value.trim();if(mode==='table'&&!info){err.textContent='اكتب '+MODES[mode][1];return}
  if(!pay){err.textContent='اختر طريقة الدفع';return}
  const r=await fetch('/api/m/'+slug+'/order',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({items:lines,mode,info,car,pay,note:$('nt').value,phone:$('ph').value})}).then(r=>r.json());
  if(permP){try{await permP}catch(e){}}
  if(r.token)location.href='/o/'+r.token;else err.textContent=r.error||'تعذر إرسال الطلب'}
init();
</script></body></html>`;

// ---------- المسارات ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const key = req.headers['x-key'];
  const ip = ipOf(req);
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('content-security-policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  const authShop = (k) => {
    if (limited('authfail', ip, 30, 600000, false)) return null;
    const sh = shopByKey(k); if (!sh) limited('authfail', ip, 30, 600000); return sh;
  };
  let m;
  try {
    if (req.method === 'GET') {
      if (p === '/') return html(res, LANDING || homePage());
      if (p === '/admin') return html(res, adminPage());
      if ((m = p.match(/^\/o\/([a-f0-9]+)$/))) { const oo = db.prepare('SELECT shop_id FROM orders WHERE token=?').get(m[1]); return html(res, orderPage(m[1], oo && db.prepare('SELECT slug,name FROM shops WHERE id=?').get(oo.shop_id))); }
      if ((m = p.match(/^\/s\/([\w-]+)$/))) { const s = shopBySlug(m[1]); if (!s) return json(res, 404, { error: 'not found' }); if (process.env.ALLOW_NUMBER_LOOKUP === '1') return html(res, findPage(s.slug, s.name)); res.writeHead(302, { location: '/m/' + s.slug }); return res.end(); }
      if ((m = p.match(/^\/screen\/([\w-]+)$/))) return html(res, screenPage(m[1]));
      if ((m = p.match(/^\/m\/([\w-]+)$/))) return html(res, menuPage(m[1], shopBySlug(m[1])));
      if ((m = p.match(/^\/img\/(\d+)$/))) {
        const im = db.prepare('SELECT image, image_mime FROM menu_items WHERE id=?').get(m[1]); if (!im || !im.image) return json(res, 404, { error: 'not found' });
        res.writeHead(200, { 'content-type': im.image_mime, 'cache-control': 'public, max-age=86400', 'content-security-policy': "default-src 'none'; sandbox" });
        return res.end(Buffer.from(im.image));
      }
      if ((m = p.match(/^\/logo\/([\w-]+)$/))) {
        const ls = shopBySlug(m[1]); if (!ls || !ls.logo) return json(res, 404, { error: 'not found' });
        res.writeHead(200, { 'content-type': ls.logo_mime, 'cache-control': 'public, max-age=86400', 'content-security-policy': "default-src 'none'; sandbox" });
        return res.end(Buffer.from(ls.logo));
      }
      if (p === '/sw.js') { res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'service-worker-allowed': '/', 'cache-control': 'no-cache' }); return res.end(SW_JS); }
      if ((m = p.match(/^\/manifest\/shop\/([\w-]+)\.json$/))) {
        const ms = shopBySlug(m[1]); if (!ms) return json(res, 404, { error: 'not found' });
        res.writeHead(200, { 'content-type': 'application/manifest+json; charset=utf-8' });
        return res.end(JSON.stringify({ name: ms.name, short_name: ms.name.slice(0, 12), start_url: '/m/' + ms.slug, scope: '/', display: 'standalone', lang: 'ar', dir: 'rtl', background_color: '#F7FBF9', theme_color: ms.brand_color || '#0E6B6B',
          icons: ms.logo ? [{ src: '/logo/' + ms.slug + '?v=' + ms.brand_v, sizes: '192x192', type: ms.logo_mime, purpose: 'any' }] : [] }));
      }
      if ((m = p.match(/^\/manifest\/([a-f0-9]+)\.json$/))) {
        const mo = db.prepare('SELECT shop_id FROM orders WHERE token=?').get(m[1]);
        const ms = mo && db.prepare('SELECT * FROM shops WHERE id=?').get(mo.shop_id);
        res.writeHead(200, { 'content-type': 'application/manifest+json; charset=utf-8' });
        return res.end(JSON.stringify({ name: ms ? ms.name : 'جيت', short_name: ms ? ms.name.slice(0, 12) : 'جيت', start_url: '/o/' + m[1], scope: '/', display: 'standalone', lang: 'ar', dir: 'rtl', background_color: '#F7FBF9', theme_color: (ms && ms.brand_color) || '#0E6B6B',
          icons: ms && ms.logo ? [{ src: '/logo/' + ms.slug + '?v=' + ms.brand_v, sizes: '192x192', type: ms.logo_mime, purpose: 'any' }] : [] }));
      }
    }
    if (p === '/api/shops' && req.method === 'POST') {
      if (limited('shop', ip, 5, 3600000, false) || limited('shoptry', ip, 60, 3600000)) return tooMany(res);
      const body = await readBody(req); const v = validateProfile(body, true); if (v.error) return json(res, 400, { error: v.error });
      const pe = passErr(body.password); if (pe) return json(res, 400, { error: pe });
      if (db.prepare('SELECT 1 FROM shops WHERE cr_number=?').get(v.cr)) return json(res, 400, { error: 'هذا السجل التجاري مسجل مسبقاً' });
      const slug = slugify(v.name), k = rand(16);
      db.prepare('INSERT INTO shops(name,slug,admin_key,created_at,cr_number,owner_phone,address,branches,map_url,instagram,tiktok,snapchat,pass_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(v.name, slug, sha(k), Date.now(), v.cr, v.phone, v.address, v.branches, v.map_url || '', v.instagram || '', v.tiktok || '', v.snapchat || '', hashPass(String(body.password)));
      limited('shop', ip, 5, 3600000);
      return json(res, 201, { slug, key: k });
    }
    if (p === '/api/login' && req.method === 'POST') {
      if (limited('login', ip, 10, 600000)) return tooMany(res);
      const b = await readBody(req); const ph = normPhone(b.phone); const pw = String(b.password || '');
      let hit = null;
      if (ph && pw) for (const sh of db.prepare("SELECT * FROM shops WHERE owner_phone=? AND pass_hash<>''").all(ph)) if (checkPass(pw, sh.pass_hash)) { hit = sh; break; }
      if (!hit) return json(res, 401, { error: 'رقم الجوال أو كلمة المرور غير صحيحة' });
      const tk = rand(24); db.prepare('INSERT INTO sessions(token_hash,shop_id,created_at) VALUES(?,?,?)').run(sha(tk), hit.id, Date.now());
      db.prepare('DELETE FROM sessions WHERE created_at<?').run(Date.now() - SESSION_MS);
      return json(res, 200, { key: tk });
    }
    if (p === '/api/password' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const pw = (await readBody(req)).password; const pe = passErr(pw); if (pe) return json(res, 400, { error: pe });
      db.prepare('UPDATE shops SET pass_hash=? WHERE id=?').run(hashPass(String(pw)), s.id); return json(res, 200, { ok: true });
    }
    if (p === '/api/me') { const s = authShop(key); return s ? json(res, 200, { shop: profileOf(s), billing: billingOf(s), pay: { ...PAYINFO, ref: s.owner_phone } }) : json(res, 401, { error: 'unauthorized' }); }
    if (p === '/api/profile' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const v = validateProfile(await readBody(req)); if (v.error) return json(res, 400, { error: v.error });
      if (db.prepare('SELECT 1 FROM shops WHERE cr_number=? AND id!=?').get(v.cr, s.id)) return json(res, 400, { error: 'هذا السجل التجاري مسجل مسبقاً' });
      db.prepare('UPDATE shops SET name=?, cr_number=?, owner_phone=?, address=?, branches=?, map_url=COALESCE(?,map_url), instagram=COALESCE(?,instagram), tiktok=COALESCE(?,tiktok), snapchat=COALESCE(?,snapchat) WHERE id=?').run(v.name, v.cr, v.phone, v.address, v.branches, v.map_url, v.instagram, v.tiktok, v.snapchat, s.id);
      publish('admin:' + s.id); return json(res, 200, { shop: profileOf(db.prepare('SELECT * FROM shops WHERE id=?').get(s.id)) });
    }
    if (p === '/privacy' && req.method === 'GET') return html(res, privacyPage());
    if (p === '/terms' && req.method === 'GET') return html(res, termsPage());
    if (p === '/owner' && req.method === 'GET') return OWNER_KEY ? html(res, ownerPage()) : json(res, 404, { error: 'not found' });
    if (p === '/api/owner/reset' && req.method === 'POST') {
      if (!OWNER_KEY) return json(res, 404, { error: 'not found' });
      if (limited('authfail', ip, 30, 600000, false)) return tooMany(res);
      const given = crypto.createHash('sha256').update(String(req.headers['x-owner-key'] || '')).digest();
      if (!crypto.timingSafeEqual(given, crypto.createHash('sha256').update(OWNER_KEY).digest())) { limited('authfail', ip, 30, 600000); return json(res, 401, { error: 'unauthorized' }); }
      const b = await readBody(req); const pe = passErr(b.password); if (pe) return json(res, 400, { error: pe });
      const r = db.prepare('UPDATE shops SET pass_hash=? WHERE slug=?').run(hashPass(String(b.password)), String(b.slug || ''));
      if (!r.changes) return json(res, 404, { error: 'المحل غير موجود' });
      db.prepare('DELETE FROM sessions WHERE shop_id=(SELECT id FROM shops WHERE slug=?)').run(String(b.slug)); return json(res, 200, { ok: true });
    }
    if (p === '/api/owner/activate' && req.method === 'POST') {
      if (!OWNER_KEY) return json(res, 404, { error: 'not found' });
      if (limited('authfail', ip, 30, 600000, false)) return tooMany(res);
      const given = crypto.createHash('sha256').update(String(req.headers['x-owner-key'] || '')).digest();
      if (!crypto.timingSafeEqual(given, crypto.createHash('sha256').update(OWNER_KEY).digest())) { limited('authfail', ip, 30, 600000); return json(res, 401, { error: 'unauthorized' }); }
      const b = await readBody(req); const days = Math.floor(Number(b.days));
      if (!(days >= 1 && days <= 400)) return json(res, 400, { error: 'عدد الأيام غير صحيح' });
      const sh = shopBySlug(String(b.slug || '')); if (!sh) return json(res, 404, { error: 'المحل غير موجود' });
      const base = Math.max(sh.paid_until || 0, sh.created_at + TRIAL_MS, Date.now());
      db.prepare('UPDATE shops SET paid_until=? WHERE id=?').run(base + days * 864e5, sh.id);
      return json(res, 200, { ok: true, billing: billingOf(shopBySlug(sh.slug)) });
    }
    if (p === '/api/owner/shops' && req.method === 'GET') {
      if (!OWNER_KEY) return json(res, 404, { error: 'not found' });
      if (limited('authfail', ip, 30, 600000, false)) return tooMany(res);
      const given = crypto.createHash('sha256').update(String(req.headers['x-owner-key'] || '')).digest();
      if (!crypto.timingSafeEqual(given, crypto.createHash('sha256').update(OWNER_KEY).digest())) { limited('authfail', ip, 30, 600000); return json(res, 401, { error: 'unauthorized' }); }
      const rows = db.prepare('SELECT s.*, (SELECT COUNT(*) FROM orders o WHERE o.shop_id=s.id) AS orders_count, (SELECT MAX(o.created_at) FROM orders o WHERE o.shop_id=s.id) AS last_order, (SELECT COUNT(DISTINCT o.phone) FROM orders o WHERE o.shop_id=s.id AND LENGTH(COALESCE(o.phone,0))>0) AS customers_count FROM shops s ORDER BY s.id DESC').all();
      return json(res, 200, { shops: rows.map((r) => ({ ...profileOf(r), created_at: r.created_at, orders_count: r.orders_count, last_order: r.last_order, customers_count: r.customers_count, billing: billingOf(r), paid_until: r.paid_until })) });
    }
    if (p === '/api/events/ticket' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const t = rand(16); tickets.set(t, { id: s.id, exp: Date.now() + 12 * 3600000 }); return json(res, 200, { t });
    }
    if (p === '/api/events/admin') {
      const tk = tickets.get(url.searchParams.get('t') || ''); if (!tk || tk.exp < Date.now()) return json(res, 401, { error: 'unauthorized' });
      return subscribe('admin:' + tk.id, res, ip);
    }
    if ((m = p.match(/^\/api\/events\/order\/([a-f0-9]+)$/))) return subscribe('order:' + m[1], res, ip);
    if ((m = p.match(/^\/api\/events\/screen\/([\w-]+)$/))) return subscribe('screen:' + m[1], res, ip);
    if (p === '/api/push/key' && req.method === 'GET') return json(res, 200, { key: VAPID.pubB64 });
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/push$/)) && req.method === 'POST') {
      if (limited('push', ip, 10, 600000)) return tooMany(res);
      const o = db.prepare('SELECT id FROM orders WHERE token=?').get(m[1]);
      if (!o) return json(res, 404, { error: 'not found' });
      const sub = (await readBody(req)).subscription || {};
      const ep = String(sub.endpoint || ''), p256dh = String(sub.keys?.p256dh || ''), au = String(sub.keys?.auth || '');
      if (!pushEndpointOk(ep) || Buffer.from(p256dh, 'base64url').length !== 65 || Buffer.from(au, 'base64url').length !== 16) return json(res, 400, { error: 'اشتراك غير صالح' });
      if (db.prepare('SELECT COUNT(*) c FROM push_subs WHERE order_id=?').get(o.id).c >= 3) return json(res, 400, { error: 'تجاوزت الحد' });
      db.prepare('INSERT OR REPLACE INTO push_subs(order_id,endpoint,p256dh,auth) VALUES(?,?,?,?)').run(o.id, ep, p256dh, au);
      return json(res, 200, { ok: true });
    }

    // ----- الولاء -----
    if (p === '/api/loyalty' && req.method === 'GET') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const customers = db.prepare('SELECT phone, name, code, stamps, rewards FROM loyalty WHERE shop_id=? ORDER BY rewards DESC, stamps DESC LIMIT 300').all(s.id);
      return json(res, 200, { needed: s.stamps_needed, reward: s.reward, customers, brand: brandOf(s) });
    }
    if (p === '/api/brand' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      if (limited('brand', ip, 20, 600000)) return tooMany(res);
      const b = await readBody(req, 600000);
      if (b.__big) return json(res, 413, { error: 'الصورة كبيرة، جرّب صورة أصغر' });
      let color = s.brand_color;
      if (b.color !== undefined) { color = String(b.color || ''); if (color && !/^#[0-9a-fA-F]{6}$/.test(color)) return json(res, 400, { error: 'لون غير صحيح' }); }
      if (b.remove_logo) db.prepare("UPDATE shops SET logo=NULL, logo_mime='' WHERE id=?").run(s.id);
      if (b.logo) {
        const mm = /^data:image\/(?:png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(b.logo));
        if (!mm) return json(res, 400, { error: 'صيغة الصورة غير مدعومة' });
        const buf = Buffer.from(mm[1], 'base64');
        if (buf.length > 300000) return json(res, 400, { error: 'الشعار أكبر من 300 كيلوبايت' });
        const mime = sniffImage(buf); if (!mime) return json(res, 400, { error: 'الملف ليس صورة صحيحة' });
        db.prepare('UPDATE shops SET logo=?, logo_mime=? WHERE id=?').run(buf, mime, s.id);
      }
      db.prepare('UPDATE shops SET brand_color=?, brand_v=? WHERE id=?').run(color, Date.now(), s.id);
      publish('admin:' + s.id);
      return json(res, 200, { brand: brandOf(db.prepare('SELECT * FROM shops WHERE id=?').get(s.id)) });
    }
    if (p === '/api/loyalty/settings' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const b = await readBody(req);
      const needed = Math.max(2, Math.min(30, Math.floor(Number(b.needed)) || s.stamps_needed));
      const reward = String(b.reward || '').trim().slice(0, 60) || s.reward;
      db.prepare('UPDATE shops SET stamps_needed=?, reward=? WHERE id=?').run(needed, reward, s.id);
      publish('admin:' + s.id); return json(res, 200, { ok: true });
    }
    if (p === '/api/loyalty/redeem' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const b = await readBody(req);
      const r = db.prepare('UPDATE loyalty SET rewards=rewards-1, claim_at=0, redeemed_at=? WHERE shop_id=? AND phone=? AND rewards>0').run(Date.now(), s.id, String(b.phone || ''));
      if (!r.changes) return json(res, 400, { error: 'لا توجد مكافأة لهذا الرقم' });
      publish('admin:' + s.id);
      const o = db.prepare("SELECT token FROM orders WHERE shop_id=? AND phone=? ORDER BY id DESC LIMIT 1").get(s.id, String(b.phone || ''));
      if (o) publish('order:' + o.token);
      return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/claim$/)) && req.method === 'POST') {
      if (limited('claim', ip, 10, 600000)) return tooMany(res);
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]);
      if (!o || !o.phone) return json(res, 404, { error: 'not found' });
      const r = db.prepare('UPDATE loyalty SET claim_at=? WHERE shop_id=? AND phone=? AND rewards>0 AND claim_at=0').run(Date.now(), o.shop_id, o.phone);
      if (!r.changes) return json(res, 400, { error: 'لا توجد مكافأة جاهزة أو أنك أرسلت الطلب مسبقاً' });
      publish('admin:' + o.shop_id); publish('order:' + o.token);
      return json(res, 200, { ok: true });
    }
    if (p === '/api/loyalty/claim/cancel' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const b = await readBody(req);
      db.prepare('UPDATE loyalty SET claim_at=0 WHERE shop_id=? AND phone=?').run(s.id, String(b.phone || ''));
      publish('admin:' + s.id);
      const o = db.prepare('SELECT token FROM orders WHERE shop_id=? AND phone=? ORDER BY id DESC LIMIT 1').get(s.id, String(b.phone || ''));
      if (o) publish('order:' + o.token);
      return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/phone$/)) && req.method === 'POST') {
      if (limited('phone', ip, 10, 600000)) return tooMany(res);
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]);
      if (!o) return json(res, 404, { error: 'not found' });
      const body = await readBody(req); const phone = normPhone(body.phone); const nm = cleanName(body.name);
      if (nm.length < 2) return json(res, 400, { error: 'اكتب اسمك (حرفين على الأقل)' });
      if (!phone) return json(res, 400, { error: 'اكتب رقم جوال سعودي صحيح، مثل 0551234567' });
      if (o.stamped) return json(res, 400, { error: 'تم احتساب هذا الطلب' });
      db.prepare('UPDATE orders SET phone=? WHERE id=?').run(phone, o.id);
      ensureCard(o.shop_id, phone, nm);
      if (o.status === 'done') award(db.prepare('SELECT * FROM shops WHERE id=?').get(o.shop_id), { id: o.id, phone });
      publish('order:' + o.token); publish('admin:' + o.shop_id); return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/name$/)) && req.method === 'POST') {
      if (limited('phone', ip, 10, 600000)) return tooMany(res);
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]); if (!o || !o.phone) return json(res, 404, { error: 'not found' });
      const nm = cleanName((await readBody(req)).name); if (nm.length < 2) return json(res, 400, { error: 'اكتب اسمك (حرفين على الأقل)' });
      ensureCard(o.shop_id, o.phone, nm); publish('order:' + o.token); return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/card\.svg$/)) && req.method === 'GET') {
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]); if (!o || !o.phone) return json(res, 404, { error: 'not found' });
      const sh = db.prepare('SELECT slug FROM shops WHERE id=?').get(o.shop_id); const c = ensureCard(o.shop_id, o.phone);
      res.writeHead(200, { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(qrSvg(baseUrl(req) + '/c/' + sh.slug + '/' + c.code, 2));
    }
    if ((m = p.match(/^\/c\/([\w-]+)\/(\d{1,6})$/)) && req.method === 'GET') {
      const sh = shopBySlug(m[1]); if (!sh) return json(res, 404, { error: 'not found' });
      return html(res, HEAD('بطاقة ولاء') + '<div class="wrap" style="max-width:460px;padding-top:60px"><div class="card" style="text-align:center"><h1 style="margin-bottom:8px">' + esc(sh.name) + '</h1><p style="margin:0 0 6px">بطاقة ولاء رقم <strong>' + Number(m[2]) + '</strong></p><p style="margin:0;color:var(--muted)">أعطِ هذا الرمز للكاشير ليمسحه أو يبحث برقم البطاقة.</p></div></div></body></html>');
    }
    // ----- التقارير -----
    if (p === '/api/reports' && req.method === 'GET') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const days = [7, 30, 90, 365].includes(Number(url.searchParams.get('days'))) ? Number(url.searchParams.get('days')) : 7;
      const cutoff = dayStr((days - 1) * 864e5);
      const rows = db.prepare('SELECT * FROM orders WHERE shop_id=? AND day>=?').all(s.id, cutoff);
      const avg = (a) => (a.length ? Math.round((a.reduce((x, y) => x + y, 0) / a.length / 60000) * 10) / 10 : null);
      const prep = rows.filter((o) => o.ready_at).map((o) => o.ready_at - (o.accepted_at || o.created_at)).filter((x) => x >= 0);
      const come = rows.filter((o) => o.coming_at && o.ready_at).map((o) => o.coming_at - o.ready_at).filter((x) => x >= 0);
      const byDay = new Map(); for (let i = days - 1; i >= 0; i--) byDay.set(dayStr(i * 864e5), { day: dayStr(i * 864e5), count: 0, revenue: 0 });
      let revenue = 0;
      for (const o of rows) { const d = byDay.get(o.day); if (d) { d.count++; if (o.status === 'done') d.revenue += o.total; } if (o.status === 'done') revenue += o.total; }
      const top = db.prepare('SELECT oi.name AS name, SUM(oi.qty) AS qty FROM order_items oi JOIN orders o ON o.id=oi.order_id WHERE o.shop_id=? AND o.day>=? GROUP BY oi.name ORDER BY qty DESC LIMIT 5').all(s.id, cutoff);
      const payLabel = (v) => PAYS[v] ? PAYS[v].replace(' عند الاستلام', '') : 'غير محدد';
      const byPayMap = new Map();
      for (const o of rows) { const k = PAYS[o.pay] ? o.pay : ''; const e = byPayMap.get(k) || { pay: payLabel(k), count: 0, revenue: 0 }; e.count++; if (o.status === 'done') e.revenue += o.total; byPayMap.set(k, e); }
      const by_pay = [...byPayMap.values()].sort((a, b) => b.count - a.count);
      const rated = rows.filter((o) => o.rating > 0);
      const avg_rating = rated.length ? Math.round(rated.reduce((x, o) => x + o.rating, 0) / rated.length * 10) / 10 : null;
      return json(res, 200, { days, by_pay, avg_rating, rated_count: rated.length, total_orders: rows.length, done_orders: rows.filter((o) => o.status === 'done').length, revenue,
        avg_prep_min: avg(prep), avg_come_min: avg(come), by_day: [...byDay.values()], top_items: top });
    }
    if (p === '/api/export.csv' && req.method === 'GET') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const days = [7, 30, 90, 365].includes(Number(url.searchParams.get('days'))) ? Number(url.searchParams.get('days')) : 30;
      const rows = db.prepare('SELECT * FROM orders WHERE shop_id=? AND day>=? ORDER BY id').all(s.id, dayStr((days - 1) * 864e5));
      const head = ['التاريخ', 'رقم الطلب', 'الطلب', 'الحالة', 'طريقة الاستلام', 'طريقة الدفع', 'المجموع', 'الجوال'];
      const lines = [head.map(csvCell).join(',')].concat(rows.map((o) => [o.day, o.number, o.item, o.status, MODES[o.mode] || '', PAYS[o.pay] || '', o.total, o.phone].map(csvCell).join(',')));
      res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="jeet-orders.csv"' });
      return res.end('﻿' + lines.join('\r\n'));
    }
    // ----- المنيو (للكاشير) -----
    if (p === '/api/menu') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      if (req.method === 'GET') return json(res, 200, { items: db.prepare('SELECT ' + MENU_COLS + ' FROM menu_items WHERE shop_id=? ORDER BY category, id').all(s.id).map(menuRow) });
      if (req.method === 'POST') {
        const b = await readBody(req, 300000); const name = String(b.name || '').trim().slice(0, 60);
        if (b.__big) return json(res, 413, { error: 'الصورة كبيرة، جرّب صورة أصغر' });
        const price = Math.max(0, Math.min(100000, parseFloat(b.price) || 0));
        if (!name) return json(res, 400, { error: 'اسم الصنف مطلوب' });
        let img = null; if (b.image) { img = parseImage(b.image); if (img.error) return json(res, 400, { error: img.error }); }
        const ins = db.prepare('INSERT INTO menu_items(shop_id,name,price,category) VALUES(?,?,?,?)').run(s.id, name, price, String(b.category || '').trim().slice(0, 40));
        if (img) db.prepare('UPDATE menu_items SET image=?, image_mime=?, image_v=? WHERE id=?').run(img.buf, img.mime, Date.now(), Number(ins.lastInsertRowid));
        publish('admin:' + s.id); return json(res, 201, { ok: true });
      }
    }
    if ((m = p.match(/^\/api\/menu\/(\d+)\/image$/)) && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      if (limited('img', ip, 60, 600000)) return tooMany(res);
      const it = db.prepare('SELECT id FROM menu_items WHERE id=? AND shop_id=?').get(m[1], s.id); if (!it) return json(res, 404, { error: 'not found' });
      const b = await readBody(req, 300000); if (b.__big) return json(res, 413, { error: 'الصورة كبيرة، جرّب صورة أصغر' });
      if (b.remove) db.prepare("UPDATE menu_items SET image=NULL, image_mime='', image_v=? WHERE id=?").run(Date.now(), it.id);
      else { const img = parseImage(b.image); if (img.error) return json(res, 400, { error: img.error }); db.prepare('UPDATE menu_items SET image=?, image_mime=?, image_v=? WHERE id=?').run(img.buf, img.mime, Date.now(), it.id); }
      publish('admin:' + s.id); return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/menu\/(\d+)(\/toggle)?$/))) {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      if (m[2] && req.method === 'POST') db.prepare('UPDATE menu_items SET available=1-available WHERE id=? AND shop_id=?').run(m[1], s.id);
      else if (!m[2] && req.method === 'DELETE') db.prepare('DELETE FROM menu_items WHERE id=? AND shop_id=?').run(m[1], s.id);
      else return json(res, 405, { error: 'method' });
      publish('admin:' + s.id); return json(res, 200, { ok: true });
    }
    // ----- المنيو والطلب (للعميل) -----
    if ((m = p.match(/^\/api\/m\/([\w-]+)\/qr\.svg$/)) && req.method === 'GET') {
      const s = shopBySlug(m[1]); if (!s) return json(res, 404, { error: 'not found' });
      res.writeHead(200, { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(qrSvg(baseUrl(req) + '/m/' + s.slug));
    }
    if ((m = p.match(/^\/api\/m\/([\w-]+)$/)) && req.method === 'GET') {
      const s = shopBySlug(m[1]); if (!s) return json(res, 404, { error: 'not found' });
      const items = db.prepare('SELECT ' + MENU_COLS + ' FROM menu_items WHERE shop_id=? AND available=1 ORDER BY category, id').all(s.id).map(menuRow);
      return json(res, 200, { shop: s.name, brand: brandOf(s), welcome: s.welcome || '', items });
    }
    if ((m = p.match(/^\/api\/m\/([\w-]+)\/order$/)) && req.method === 'POST') {
      const s = shopBySlug(m[1]); if (!s) return json(res, 404, { error: 'not found' });
      if (billingOf(s).state === 'expired') return json(res, 402, { error: 'الطلب غير متاح حالياً في هذا المحل' });
      if (limited('order', ip, 8, 600000)) return tooMany(res);
      const b = await readBody(req);
      const mode = String(b.mode || ''); let info = String(b.info || '').trim().slice(0, 60);
      if (mode === 'car') {
        const c = b.car && typeof b.car === 'object' ? b.car : {}; const cl = (v, n) => String(v || '').replace(/[<>\n\r]/g, ' ').trim().slice(0, n);
        const cn = cl(c.name, 30), cc = cl(c.color, 20), cp = cl(c.plate, 12);
        if (!cn || !cc || !cp) return json(res, 400, { error: 'اكتب اسم السيارة ولونها ورقم اللوحة' });
        info = cn + ' · ' + cc + ' · ' + cp;
      }
      if (!MODES[mode]) return json(res, 400, { error: 'اختر طريقة الاستلام' });
      if (mode === 'table' && !info) return json(res, 400, { error: 'اكتب تفاصيل الاستلام' });
      const pay = String(b.pay || ''); if (!PAYS[pay]) return json(res, 400, { error: 'اختر طريقة الدفع' });
      const note = String(b.note || '').replace(/[<>\r]/g, ' ').trim().slice(0, 150);
      const phone = b.phone ? normPhone(b.phone) : '';
      if (b.phone && !phone) return json(res, 400, { error: 'رقم الجوال غير صحيح' });
      const lines = Array.isArray(b.items) ? b.items.slice(0, 30) : [];
      const parts = [], picked = []; let total = 0;
      for (const l of lines) {
        const qty = Math.floor(Number(l.qty)); const it = db.prepare('SELECT * FROM menu_items WHERE id=? AND shop_id=? AND available=1').get(Number(l.id), s.id);
        if (!it || !(qty >= 1 && qty <= 20)) continue;
        parts.push(qty + '× ' + it.name); picked.push([it.name, qty]); total += qty * it.price;
      }
      if (!parts.length) return json(res, 400, { error: 'السلة فاضية' });
      if (db.prepare("SELECT COUNT(*) c FROM orders WHERE shop_id=? AND status='new'").get(s.id).c >= 40) return json(res, 429, { error: 'المحل مشغول حالياً، حاول بعد قليل' });
      const d = today(); const token = rand(8);
      const num = db.prepare('SELECT COALESCE(MAX(number),0)+1 AS n FROM orders WHERE shop_id=? AND day=?').get(s.id, d).n;
      const ins = db.prepare("INSERT INTO orders(shop_id,number,item,token,status,day,created_at,mode,mode_info,total,phone,pay,note) VALUES(?,?,?,?, 'new',?,?,?,?,?,?,?,?)")
        .run(s.id, num, parts.join('، ').slice(0, 300), token, d, Date.now(), mode, info, total, phone || '', pay, note);
      for (const [name, qty] of picked) db.prepare('INSERT INTO order_items(order_id,name,qty) VALUES(?,?,?)').run(ins.lastInsertRowid, name, qty);
      publish('admin:' + s.id);
      return json(res, 201, { number: num, token });
    }

    if ((m = p.match(/^\/api\/orders\/(\d+)\/qr\.svg$/)) && req.method === 'GET') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const o = db.prepare('SELECT token FROM orders WHERE id=? AND shop_id=?').get(m[1], s.id);
      if (!o) return json(res, 404, { error: 'not found' });
      res.writeHead(200, { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(qrSvg(baseUrl(req) + '/o/' + o.token));
    }
    if (p === '/api/orders') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      if (req.method === 'GET') {
        const rows = db.prepare("SELECT * FROM orders WHERE shop_id=? AND day=? AND status!='done' ORDER BY id").all(s.id, today());
        const claims = db.prepare('SELECT phone, name, code FROM loyalty WHERE shop_id=? AND claim_at>0 AND rewards>0 ORDER BY claim_at').all(s.id);
        return json(res, 200, { orders: rows.map(pub), claims, reward: s.reward });
      }
      if (req.method === 'POST') {
        if (billingOf(s).state === 'expired') return json(res, 402, { error: 'انتهت الفترة التجريبية. اشترك لمتابعة استقبال الطلبات (تفاصيل التحويل في تبويب بيانات المحل).' });
        const b = await readBody(req); const item = String(b.item || '').trim().slice(0, 80);
        const d = today();
        const next = db.prepare('SELECT COALESCE(MAX(number),0)+1 AS n FROM orders WHERE shop_id=? AND day=?').get(s.id, d).n;
        const token = rand(8);
        const ph = b.phone ? normPhone(b.phone) : '';
        if (b.phone && !ph) return json(res, 400, { error: 'رقم الجوال غير صحيح' });
        const insC = db.prepare('INSERT INTO orders(shop_id,number,item,token,day,created_at,phone) VALUES(?,?,?,?,?,?,?)').run(s.id, next, item, token, d, Date.now(), ph || '');
        publish('admin:' + s.id); publish('screen:' + s.slug);
        return json(res, 201, { id: Number(insC.lastInsertRowid), number: next, token });
      }
    }
    if ((m = p.match(/^\/api\/orders\/(\d+)\/(accept|ready|done)$/)) && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const o = db.prepare('SELECT * FROM orders WHERE id=? AND shop_id=?').get(m[1], s.id);
      if (!o) return json(res, 404, { error: 'not found' });
      if (m[2] === 'accept') db.prepare("UPDATE orders SET status='preparing', accepted_at=? WHERE id=? AND status='new'").run(Date.now(), o.id);
      else { const status = m[2] === 'ready' ? 'ready' : 'done';
        db.prepare(`UPDATE orders SET status=?, ${status === 'ready' ? 'ready_at' : 'done_at'}=? WHERE id=?`).run(status, Date.now(), o.id);
        if (status === 'done' && o.phone && !o.stamped && o.status !== 'new') award(s, o);
        if (status === 'ready') notifyReady(o, s).catch(() => {}); }
      publish('admin:' + s.id); publish('order:' + o.token); publish('screen:' + s.slug);
      return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)$/)) && req.method === 'GET') {
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]);
      if (!o) return json(res, 404, { error: 'not found' });
      const s = db.prepare('SELECT * FROM shops WHERE id=?').get(o.shop_id);
      const mc = db.prepare('SELECT COUNT(*) AS c FROM menu_items WHERE shop_id=? AND available=1').get(o.shop_id).c;
      return json(res, 200, { shop: s.name, brand: brandOf(s), menu: { url: '/m/' + s.slug, count: mc }, links: linksOf(s), rating: { value: o.rating, google: o.rating > 0 ? s.google_url : '' }, order: pub(o), loyalty: { needed: s.stamps_needed, reward: s.reward, card: cardFor(o.shop_id, o.phone) } });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/rate$/)) && req.method === 'POST') {
      if (limited('rate', ip, 20, 600000)) return tooMany(res);
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]);
      if (!o) return json(res, 404, { error: 'not found' });
      const b = await readBody(req); const rating = Math.floor(Number(b.rating));
      if (!(rating >= 1 && rating <= 5)) return json(res, 400, { error: 'اختر عدد النجوم' });
      if (o.status !== 'done') return json(res, 400, { error: 'تقدر تقيّم بعد استلام الطلب' });
      const fb = String(b.feedback || '').trim().slice(0, 300);
      const r = db.prepare("UPDATE orders SET rating=?, feedback=? WHERE id=? AND rating=0 AND status='done'").run(rating, fb, o.id);
      if (!r.changes) return json(res, 400, { error: 'تم تقييم هذا الطلب' });
      publish('order:' + o.token); publish('admin:' + o.shop_id); return json(res, 200, { ok: true });
    }
    if (p === '/api/ratings' && req.method === 'GET') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const agg = db.prepare('SELECT COUNT(*) AS c, AVG(rating) AS a FROM orders WHERE shop_id=? AND rating>0').get(s.id);
      const dist = [1, 2, 3, 4, 5].map((n) => ({ stars: n, count: db.prepare('SELECT COUNT(*) AS c FROM orders WHERE shop_id=? AND rating=?').get(s.id, n).c }));
      const items = db.prepare("SELECT number, day, rating, feedback FROM orders WHERE shop_id=? AND rating>0 AND (rating<=3 OR feedback!='') ORDER BY id DESC LIMIT 50").all(s.id);
      return json(res, 200, { google_url: s.google_url, count: agg.c, avg: agg.c ? Math.round(agg.a * 10) / 10 : null, dist, items });
    }
    if (p === '/api/welcome' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const w = String((await readBody(req)).welcome || '').replace(/[<>]/g, ' ').replace(/\r/g, '').trim().slice(0, 160);
      db.prepare('UPDATE shops SET welcome=? WHERE id=?').run(w, s.id);
      return json(res, 200, { ok: true, welcome: w });
    }
    if (p === '/api/ratings/settings' && req.method === 'POST') {
      const s = authShop(key); if (!s) return json(res, 401, { error: 'unauthorized' });
      const u = String((await readBody(req)).google_url || '').trim();
      if (u && !googleUrlOk(u)) return json(res, 400, { error: 'الرابط لازم يكون رابط تقييم من Google (يبدأ بـ https://)' });
      db.prepare('UPDATE shops SET google_url=? WHERE id=?').run(u, s.id);
      return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/o\/([a-f0-9]+)\/coming$/)) && req.method === 'POST') {
      if (limited('coming', ip, 30, 60000)) return tooMany(res);
      const o = db.prepare('SELECT * FROM orders WHERE token=?').get(m[1]);
      if (!o) return json(res, 404, { error: 'not found' });
      if (o.status === 'ready') {
        db.prepare("UPDATE orders SET status='coming', coming_at=? WHERE id=?").run(Date.now(), o.id);
        const s = db.prepare('SELECT * FROM shops WHERE id=?').get(o.shop_id);
        publish('admin:' + s.id); publish('order:' + o.token); publish('screen:' + s.slug);
      }
      return json(res, 200, { ok: true });
    }
    if ((m = p.match(/^\/api\/s\/([\w-]+)\/find$/)) && req.method === 'GET') {
      if (process.env.ALLOW_NUMBER_LOOKUP !== '1') return json(res, 404, { error: 'not found' });
      if (limited('find', ip, 20, 60000)) return tooMany(res);
      const s = shopBySlug(m[1]); const n = parseInt(url.searchParams.get('n'), 10);
      const o = s && n ? db.prepare("SELECT token FROM orders WHERE shop_id=? AND day=? AND number=? AND status!='done'").get(s.id, today(), n) : null;
      return o ? json(res, 200, { token: o.token }) : json(res, 404, { error: 'not found' });
    }
    if ((m = p.match(/^\/api\/screen\/([\w-]+)$/)) && req.method === 'GET') {
      const s = shopBySlug(m[1]); if (!s) return json(res, 404, { error: 'not found' });
      const rows = db.prepare("SELECT * FROM orders WHERE shop_id=? AND day=? AND status IN ('preparing','ready','coming') ORDER BY id").all(s.id, today());
      return json(res, 200, { shop: s.name, orders: rows.map((o) => ({ id: o.id, number: o.number, status: o.status })) });
    }
    json(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e); if (!res.headersSent) json(res, 500, { error: 'server error' });
  }
});
if (require.main === module) server.listen(PORT, () => console.log('جيت يعمل على http://localhost:' + PORT));
module.exports = { encryptPush, decryptPush, server, VAPID };
