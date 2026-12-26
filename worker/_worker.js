/* 不白吃科技小博士 · 匿名访问统计。只管 /api/ 开头的地址。
   不存 IP、姓名和精确位置：访客编号用当天的随机数打乱，第二天作废，还原不回去。 */
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...h } });
const enc = new TextEncoder(), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const day = (t = Date.now()) => new Date(t + 288e5).toISOString().slice(0, 10);
const pbk = async (pw, salt) => hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']), 256));
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0 };
const get = async (db, k) => (await db.prepare('SELECT v FROM cfg WHERE k=?').bind(k).first())?.v;
const put = (db, k, v) => db.prepare('INSERT INTO cfg(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, v).run();

/* ---------- 收集 ---------- */
let SALT = null;
const salt = async db => {
  const d = day(); if (SALT && SALT[0] === d) return SALT[1];
  await db.batch([db.prepare("DELETE FROM cfg WHERE k LIKE 'salt:%' AND k<>?").bind('salt:' + d), db.prepare('INSERT OR IGNORE INTO cfg(k,v) VALUES(?,?)').bind('salt:' + d, rnd(16)), db.prepare('DELETE FROM ev WHERE d<?').bind(day(Date.now() - 180 * 864e5))]);
  const v = await get(db, 'salt:' + d); SALT = [d, v]; return v };
const term = (ua, touch) => {
  const has = r => r.test(ua);
  const os = has(/HarmonyOS|OpenHarmony|ArkWeb/i) ? '鸿蒙' : has(/iPad/) || has(/Macintosh/) && touch ? 'iPad' : has(/iPhone|iPod/) ? '苹果手机' : has(/Android/) ? '安卓' : has(/Windows/) ? 'Windows' : has(/Macintosh/) ? '苹果电脑' : has(/CrOS|Linux/) ? 'Linux' : '其他';
  const br = has(/MicroMessenger/i) ? '微信' : has(/QQ\//) ? 'QQ' : has(/MQQBrowser/) ? 'QQ 浏览器' : has(/UCBrowser/) ? 'UC' : has(/Quark/) ? '夸克' : has(/HuaweiBrowser/i) ? '华为浏览器' : has(/MiuiBrowser/i) ? '小米浏览器' : has(/HeyTapBrowser/i) ? 'OPPO 浏览器' : has(/VivoBrowser/i) ? 'vivo 浏览器' : has(/baidu/i) ? '百度' : has(/Edg/) ? 'Edge' : has(/Firefox|FxiOS/) ? 'Firefox' : has(/Chrome|CriOS/) ? 'Chrome' : has(/Safari/) ? 'Safari' : '其他';
  const mk = /苹果|iPad/.test(os) ? '苹果' : has(/HONOR/i) ? '荣耀' : has(/HUAWEI|HarmonyOS|OpenHarmony/i) ? '华为' : has(/Redmi|Xiaomi|MiuiBrowser|; ?(M\d{4}|2\d{3,}[A-Z\d]+)/i) ? '小米' : has(/OPPO|HeyTap|; ?P[A-Z]{3}\d/i) ? 'OPPO' : has(/vivo|; ?V\d{4}/i) ? 'vivo' : has(/SM-|Samsung/i) ? '三星' : os === '安卓' ? '其他安卓' : '电脑';
  const dev = os === 'iPad' || os === '安卓' && !has(/Mobile/) || has(/Tablet|Pad\b/i) ? '平板' : /手机|安卓|鸿蒙/.test(os) ? '手机' : '电脑';
  return { os, br, mk, dev } };
const KS = new Set(['pv', 'end', 'ls', 'lv', 'step', 'jk', 'fps', 'nogl', 'err']), hits = new Map();
const S = (x, n, r = /[^\w\u4e00-\u9fff .,:;()\/'"\-?=]/g) => typeof x === 'string' ? x.replace(r, '').slice(0, n) : '';
const N = (x, m) => Number.isFinite(x) ? Math.max(0, Math.min(m, x)) : null;
async function hit(req, db) {
  const o = req.headers.get('origin'); if (o && new URL(o).host !== new URL(req.url).host) return J({ ok: 0 }, 403);
  const ua = req.headers.get('user-agent') || ''; if (!ua || /bot|spider|crawl|headless|preview|curl|python/i.test(ua) && !/MicroMessenger/i.test(ua)) return new Response(null, { status: 204 });
  const tx = await req.text(); if (tx.length > 3000) return J({ ok: 0 }, 413);
  let b; try { b = JSON.parse(tx) } catch (e) { return J({ ok: 0 }, 400) } if (!b || !KS.has(b.k) || typeof b.p !== 'string' || !/^[a-z0-9]{0,12}$/.test(b.p) || !/^[a-z0-9-]{0,16}$/.test(b.id || '')) return J({ ok: 0 }, 400);
  const v = (await sha(await salt(db) + '|' + (req.headers.get('cf-connecting-ip') || '') + '|' + ua)).slice(0, 12), m = day() + v, c = (hits.get(m) || 0) + 1; if (hits.size > 5000) hits.clear(); hits.set(m, c); if (c > 600) return new Response(null, { status: 429 });
  const f = req.cf || {}, T = term(ua, !!b.tp);
  await db.prepare('INSERT INTO ev(t,d,v,k,p,id,lv,val,x,ct,rg,ci,isp,os,br,mk,dev,scr,n) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(Date.now(), day(), v, b.k, b.p, b.id || '', b.lv === 'hi' ? 'hi' : 'lo', N(b.val, 1e5), S(b.x, 90), S(f.country, 3), S(f.region, 40), S(f.city, 40), S(f.asOrganization, 50), T.os, T.br, T.mk, T.dev, S(b.s, 11), N(b.n, 9999)).run();
  return new Response(null, { status: 204 }) }

/* ---------- 登录 ---------- */
const CK = 'bbst', cookie = (v, age) => `${CK}=${v}; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
const authed = async (req, db) => { const m = (req.headers.get('cookie') || '').match(/(?:^|; )bbst=([0-9a-f]{64})/); if (!m) return false; const e = await get(db, 'sess:' + await sha(m[1])); return !!e && +e > Date.now() };
const login = async db => { const t = rnd(32); await db.batch([db.prepare("DELETE FROM cfg WHERE k LIKE 'sess:%' AND CAST(v AS INTEGER)<?").bind(Date.now()), db.prepare('INSERT INTO cfg(k,v) VALUES(?,?)').bind('sess:' + await sha(t), String(Date.now() + 30 * 864e5))]); return J({ ok: 1 }, 200, { 'set-cookie': cookie(t, 30 * 86400) }) };
async function gate(req, db, fn) { /* 15 分钟内最多错 8 次 */
  const f = JSON.parse(await get(db, 'fail') || '[]').filter(t => t > Date.now() - 9e5); if (f.length >= 8) return J({ e: '试错太多次了，请 15 分钟后再来' }, 429);
  let b; try { b = await req.json() } catch (e) { return J({ e: '格式不对' }, 400) }
  const r = await fn(b); if (r) return r; f.push(Date.now()); await put(db, 'fail', JSON.stringify(f)); return J({ e: '不对，请再试一次' }, 401) }
const okPw = p => typeof p === 'string' && p.length >= 8 && p.length <= 100;
async function setup(req, db) { return gate(req, db, async b => {
  const s = JSON.parse(await get(db, 'setup') || 'null'); if (!s || s.e < Date.now() || typeof b.code !== 'string' || !same(await sha(b.code), s.h)) return null; if (!okPw(b.pw)) return J({ e: '密码至少 8 位' }, 400);
  const sl = rnd(16), h = await pbk(b.pw, sl), d = await db.prepare("DELETE FROM cfg WHERE k='setup' AND v=?").bind(JSON.stringify(s)).run(); if (!d.meta.changes) return null;
  await db.batch([db.prepare("DELETE FROM cfg WHERE k LIKE 'sess:%'"), db.prepare('INSERT INTO cfg(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('pw', sl + ':' + h)]); return login(db) }) }
async function enter(req, db) { return gate(req, db, async b => { const p = await get(db, 'pw'); if (!p || !okPw(b.pw)) return null; const [sl, h] = p.split(':'); return same(await pbk(b.pw, sl), h) ? login(db) : null }) }

/* ---------- 看数据 ---------- */
async function stats(u, db) {
  const ok = x => /^\d{4}-\d\d-\d\d$/.test(x || ''), a = u.searchParams.get('a'), z = u.searchParams.get('z'); if (!ok(a) || !ok(z)) return J({ e: '日期不对' }, 400);
  const W = 'd BETWEEN ? AND ?', q = s => db.prepare(s.replace('#', W)).bind(a, z), G = c => q(`SELECT ${c} a, COUNT(DISTINCT d||v) u, SUM(k='pv') pv FROM ev WHERE # GROUP BY ${c} ORDER BY u DESC LIMIT 60`);
  const n = Math.round((Date.parse(z) - Date.parse(a)) / 864e5) + 1, pa = new Date(Date.parse(a) - n * 864e5).toISOString().slice(0, 10), pz = new Date(Date.parse(a) - 864e5).toISOString().slice(0, 10);
  const K = "COUNT(DISTINCT d||v) u, SUM(k='pv') pv, SUM(CASE WHEN k='end' THEN val END) sec, SUM(k='step') st, SUM(k='lv' AND p='play' AND val>0) win";
  const R = await db.batch([q(`SELECT ${K} FROM ev WHERE #`), db.prepare(`SELECT ${K} FROM ev WHERE ${W}`).bind(pa, pz), q("SELECT d a, COUNT(DISTINCT v) u, SUM(k='pv') pv FROM ev WHERE # GROUP BY d ORDER BY d"),
    q("SELECT ct,rg,ci, COUNT(DISTINCT d||v) u, SUM(k='pv') pv FROM ev WHERE # GROUP BY ct,rg,ci ORDER BY u DESC LIMIT 200"), G('dev'), G('os'), G('br'), G('mk'), G('scr'), G('isp'),
    q("SELECT p,id, COUNT(DISTINCT d||v) u, SUM(k='pv') pv, SUM(CASE WHEN k='end' THEN val END) sec, SUM(k='step') st FROM ev WHERE # GROUP BY p,id"),
    q("SELECT id,x, SUM(k='ls') s, SUM(k='lv' AND val>0) w, SUM(k='lv' AND val=0) f, ROUND(AVG(CASE WHEN k='lv' AND val>0 THEN val END),1) st FROM ev WHERE # AND p IN('play','fest') AND k IN('ls','lv') GROUP BY id,x"),
    q("SELECT x a, SUM(val=3) s, SUM(val=0) o, SUM(val=1) h, SUM(val=2) c FROM ev WHERE # AND k='jk' GROUP BY x ORDER BY o DESC"),
    q("SELECT id,dev, ROUND(AVG(val)) a, ROUND(MIN(val)) lo, COUNT(*) c, SUM(val<25) bad FROM ev WHERE # AND k='fps' GROUP BY id,dev"),
    q("SELECT k,p,id,x,os,br, COUNT(*) c, MAX(t) t FROM ev WHERE # AND k IN('err','nogl') GROUP BY k,p,id,x,os,br ORDER BY c DESC LIMIT 60"),
    q("SELECT CASE WHEN n<=1 THEN '第一次来' WHEN n<=3 THEN '来过 2–3 天' WHEN n<=7 THEN '来过 4–7 天' ELSE '来过 8 天以上' END a, COUNT(DISTINCT d||v) u FROM ev WHERE # AND k='pv' GROUP BY a"),
    q("SELECT CAST((t/3600000+8)%24 AS INTEGER) a, COUNT(DISTINCT d||v) u FROM ev WHERE # AND k='pv' GROUP BY a"),
    q("SELECT lv a, COUNT(DISTINCT d||v) u FROM ev WHERE # AND k='pv' GROUP BY lv")]);
  const k = ['now', 'pre', 'days', 'geo', 'dev', 'os', 'br', 'mk', 'scr', 'isp', 'page', 'lev', 'jk', 'fps', 'bad', 'again', 'hour', 'grade'], o = {}; k.forEach((x, i) => o[x] = R[i].results); return J(o) }
async function visits(u, db) { const d = u.searchParams.get('d'); if (!/^\d{4}-\d\d-\d\d$/.test(d || '')) return J({ e: '日期不对' }, 400);
  return J((await db.prepare("SELECT t,v,k,p,id,lv,val,x,ct,rg,ci,isp,os,br,mk,dev,scr,n FROM ev WHERE d=? ORDER BY t DESC LIMIT 3000").bind(d).all()).results) }

export default { async fetch(req, env) {
  const u = new URL(req.url), db = env.DB, P = req.method === 'POST', w = P && (req.headers.get('sec-fetch-site') || 'same-origin') === 'same-origin';
  if (!u.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
  try {
    if (u.pathname === '/api/hit' && P) return await hit(req, db);
    if (u.pathname === '/api/setup' && w) return await setup(req, db);
    if (u.pathname === '/api/login' && w) return await enter(req, db);
    if (!await authed(req, db)) return J({ e: '请先登录' }, 401);
    if (u.pathname === '/api/stats') return await stats(u, db);
    if (u.pathname === '/api/visits') return await visits(u, db);
    if (u.pathname === '/api/logout' && w) { const m = req.headers.get('cookie').match(/bbst=([0-9a-f]{64})/); await db.prepare('DELETE FROM cfg WHERE k=?').bind('sess:' + await sha(m[1])).run(); return J({ ok: 1 }, 200, { 'set-cookie': cookie('', 0) }) }
    return J({ e: '没有这个地址' }, 404)
  } catch (e) { return J({ e: '出错了' }, 500) } } };
