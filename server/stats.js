// Métricas anónimas de El Botón de la Tregua + panel /admin.
// Sin dependencias. Sin cookies. No guarda IPs: cada visitante es un hash diario (IP+navegador+sal que cambia cada día).
// Clave del panel: variable de entorno ADMIN_PASSWORD (solo en el servidor, nunca en el repo). Se entra solo con la clave (formulario + cookie firmada).
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = 3001, DIR = process.env.DATA_DIR || '/data', TZ = 'Europe/Madrid';
fs.mkdirSync(DIR, { recursive: true });

const dayOf = t => new Date(t).toLocaleDateString('sv-SE', { timeZone: TZ });
const hourOf = t => +new Date(t).toLocaleString('en-GB', { timeZone: TZ, hour: '2-digit', hour12: false }) % 24;

/* ---- sal diaria (se borra al cambiar de día: el hash no se puede revertir después) ---- */
let SALT = { d: '', s: '' };
try { SALT = JSON.parse(fs.readFileSync(path.join(DIR, 'salt.json'), 'utf8')); } catch (e) {}
function salt() { const d = dayOf(Date.now()); if (SALT.d !== d) { SALT = { d, s: crypto.randomBytes(16).toString('hex') }; try { fs.writeFileSync(path.join(DIR, 'salt.json'), JSON.stringify(SALT)); } catch (e) {} } return SALT.s; }

/* ---- agregados ---- */
const A = { days: {}, live: new Map() };
const inc = (o, k, n = 1) => { o[k] = (o[k] || 0) + n; };
function dayAgg(d) { return A.days[d] || (A.days[d] = { v: 0, uv: new Set(), app: new Set(), steps: {}, al: 0, sh: {}, ins: 0, cum: {}, tone: {}, os: {}, ref: {}, hr: {}, ppl: {}, inc: [] }); }
const STEP = { 's-what': 1, 's-cumbre': 1, 's-tono': 1, 's-reg': 1, 's-exp': 1, 's-dev': 1, 's-cromo': 1, 's-cert': 1, 's-about': 1, 's-inst': 1 };
function add(r) {
  const g = dayAgg(dayOf(r.t)), v = r.v; if (Date.now() - r.t < 10 * 60e3) A.live.set(v, r.t);
  if (r.e === 'v') { g.v++; g.uv.add(v); if (r.m) g.app.add(v); inc(g.os, r.os || '?'); inc(g.hr, hourOf(r.t)); inc(g.ref, r.src ? 'utm:' + r.src : (r.r || 'directo')); }
  else if (r.e === 's' && STEP[r.s]) { (g.steps[r.s] || (g.steps[r.s] = new Set())).add(v);
    if (r.c) inc(g.cum, r.c); if (r.tn) inc(g.tone, r.tn); if (r.p != null) inc(g.ppl, Math.min(+r.p || 0, 20)); if (r.i != null) g.inc.push(+r.i || 0); }
  else if (r.e === 'a') { g.al++; (g.steps.alarm || (g.steps.alarm = new Set())).add(v); }
  else if (r.e === 'sh') { inc(g.sh, r.k || '?'); (g.steps.share || (g.steps.share = new Set())).add(v); }
  else if (r.e === 'i') g.ins++;
}
// cargar histórico
for (const f of fs.readdirSync(DIR).filter(f => /^ev-\d{4}-\d{2}\.jsonl$/.test(f)).sort()) {
  for (const l of fs.readFileSync(path.join(DIR, f), 'utf8').split('\n')) { if (!l) continue; try { add(JSON.parse(l)); } catch (e) {} }
}
const clean = (x, n = 40) => typeof x === 'string' ? x.replace(/[^\p{L}\p{N} ._:\-]/gu, '').slice(0, n) : '';
function record(body, ip, ua) {
  let q; try { q = JSON.parse(body); } catch (e) { return; }
  if (!q || typeof q.e !== 'string' || !/^(v|s|a|sh|i)$/.test(q.e)) return;
  const t = Date.now(), v = crypto.createHash('sha256').update(salt() + '|' + ip + '|' + ua).digest('hex').slice(0, 16);
  const r = { t, v, e: q.e };
  if (q.e === 'v') { r.m = q.m ? 1 : 0; r.os = clean(q.os, 10); r.r = clean(q.r, 60); r.src = clean(q.src, 30); }
  if (q.e === 's') { r.s = clean(q.s, 12); if (q.c) r.c = clean(q.c, 50); if (q.t) r.tn = clean(q.t, 10); if (q.p != null) r.p = Math.min(+q.p || 0, 99); if (q.i != null) r.i = Math.min(+q.i || 0, 999); }
  if (q.e === 'a') r.n = Math.min(+q.n || 0, 999);
  if (q.e === 'sh') r.k = clean(q.k, 10);
  add(r);
  fs.appendFile(path.join(DIR, 'ev-' + dayOf(t).slice(0, 7) + '.jsonl'), JSON.stringify(r) + '\n', () => {});
}

/* ---- acceso: solo clave, con cookie firmada de 30 días ---- */
const FAIL = new Map();
const key = () => crypto.createHash('sha256').update('tregua-admin|' + process.env.ADMIN_PASSWORD).digest();
const sign = x => crypto.createHmac('sha256', key()).update(x).digest('hex');
function cookieOK(req) {
  const m = /(?:^|;\s*)tadm=(\d+)\.([a-f0-9]{64})/.exec(req.headers.cookie || ''); if (!m || +m[1] < Date.now()) return false;
  const a = Buffer.from(sign(m[1])), b = Buffer.from(m[2]); return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function pwOK(given, ip) {
  const f = FAIL.get(ip); if (f && f.n >= 8 && Date.now() - f.t < 15 * 60e3) return false;
  const a = crypto.createHash('sha256').update(String(given)).digest(), b = crypto.createHash('sha256').update(process.env.ADMIN_PASSWORD).digest();
  if (crypto.timingSafeEqual(a, b)) { FAIL.delete(ip); return true; }
  FAIL.set(ip, { n: (f && Date.now() - f.t < 15 * 60e3 ? f.n : 0) + 1, t: Date.now() }); return false;
}
const login = err => `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Centro de mando</title>
<link href="https://fonts.googleapis.com/css2?family=Anton&family=Inter:wght@600;800&display=swap" rel="stylesheet">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0a0a;color:#efe7d8;font:15px Inter,system-ui,sans-serif}form{width:min(340px,88vw)}.top{font:800 11px Inter;letter-spacing:2px;color:#e3271d;text-transform:uppercase}
h1{font:42px/1 Anton,Impact,sans-serif;text-transform:uppercase;margin:6px 0 22px}h1 span{color:#e3271d}input{width:100%;box-sizing:border-box;padding:14px;font:600 18px Inter;background:#171413;border:1.5px solid #3a3532;color:#fff;outline:none}input:focus{border-color:#e3271d}
button{width:100%;margin-top:12px;padding:14px;background:#e3271d;color:#fff;border:0;font:800 15px Inter;text-transform:uppercase;letter-spacing:1px;cursor:pointer}.err{color:#e3271d;font-weight:600;margin:10px 0 0}</style></head>
<body><form method="post" action="/admin/login"><div class="top">GDN · Acceso restringido</div><h1>Centro de <span>mando</span></h1>
<input type="password" name="k" placeholder="Clave" autofocus autocomplete="current-password"><button>Entrar</button>${err ? '<p class="err">Clave incorrecta. Ya, claro.</p>' : ''}</form></body></html>`;

/* ---- panel ---- */
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = n => Number(n).toLocaleString('es-ES');
function merge(days) {
  const M = { v: 0, uv: new Set(), app: new Set(), steps: {}, al: 0, sh: {}, ins: 0, cum: {}, tone: {}, os: {}, ref: {}, hr: {}, ppl: {}, inc: [] };
  for (const d of days) { const g = A.days[d]; if (!g) continue;
    M.v += g.v; M.al += g.al; M.ins += g.ins; M.inc.push(...g.inc);
    // únicos: visitante-día (el hash cambia cada día, así que se suman los de cada día)
    for (const x of g.uv) M.uv.add(d + x); for (const x of g.app) M.app.add(d + x);
    for (const [k, s] of Object.entries(g.steps)) { const t = M.steps[k] || (M.steps[k] = new Set()); for (const x of s) t.add(d + x); }
    for (const k of ['sh', 'cum', 'tone', 'os', 'ref', 'hr', 'ppl']) for (const [a, b] of Object.entries(g[k])) inc(M[k], a, b); }
  return M;
}
function bars(obj, label = k => k, max = 12) {
  const e = Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, max), tot = e.reduce((s, x) => s + x[1], 0) || 1;
  if (!e.length) return '<p class="mut">Sin datos todavía.</p>';
  return e.map(([k, n]) => `<div class="bar"><span>${esc(label(k))}</span><i style="width:${(n / e[0][1] * 100).toFixed(1)}%"></i><b>${fmt(n)}</b><em>${Math.round(n / tot * 100)}%</em></div>`).join('');
}
function page(range) {
  const all = Object.keys(A.days).sort(), today = dayOf(Date.now());
  const n = range === 'hoy' ? 1 : range === '7' ? 7 : range === '30' ? 30 : 0;
  const days = n ? all.filter(d => (Date.parse(today) - Date.parse(d)) / 864e5 < n) : all;
  const M = merge(days), live = [...A.live.values()].filter(t => Date.now() - t < 5 * 60e3).length;
  const S = k => (M.steps[k] ? M.steps[k].size : 0);
  const visit = M.uv.size, games = S('s-dev'), avgAl = games ? (M.al / games).toFixed(1).replace('.', ',') : '0';
  const shTot = Object.values(M.sh).reduce((a, b) => a + b, 0);
  const funnel = [['Entraron en la portada', visit], ['Pulsaron «Activar protocolo»', S('s-what')], ['Probaron el sonido y eligieron cumbre', S('s-cumbre')],
    ['Eligieron tono', S('s-tono')], ['Abrieron el registro de sospechosos', S('s-reg')], ['Ficharon a la mesa (expediente)', S('s-exp')],
    ['Encendieron el dispositivo', games], ['Pulsaron el botón al menos una vez', S('alarm')], ['Llegaron al cromo final', S('s-cromo')], ['Compartieron algo', S('share')]];
  const fun = funnel.map(([t, v], i) => `<div class="fn"><span>${i + 1}. ${t}</span><i style="width:${visit ? (v / visit * 100).toFixed(1) : 0}%"></i><b>${fmt(v)}</b><em>${visit ? Math.round(v / visit * 100) : 0}%</em></div>`).join('');
  const last30 = Array.from({ length: 30 }, (_, i) => dayOf(Date.parse(today + 'T12:00:00Z') - (29 - i) * 864e5));
  const E = { uv: new Set(), steps: {} }, gd = d => A.days[d] || E;
  const mx = Math.max(1, ...last30.map(d => gd(d).uv.size));
  const chart = last30.map((d, i) => { const g = gd(d), u = g.uv.size, p = g.steps['s-dev'] ? g.steps['s-dev'].size : 0;
    return `<div class="col" title="${d}: ${u} visitantes, ${p} partidas"><i style="height:${u / mx * 100}%"></i><s style="height:${p / mx * 100}%"></s><small>${i % 5 === 4 ? d.slice(8) : ''}</small></div>`; }).join('');
  const rows = all.slice().reverse().map(d => { const g = A.days[d], st = k => g.steps[k] ? g.steps[k].size : 0;
    return `<tr><td>${d}</td><td>${fmt(g.uv.size)}</td><td>${fmt(g.v)}</td><td>${fmt(g.app.size)}</td><td>${fmt(st('s-dev'))}</td><td>${fmt(g.al)}</td><td>${fmt(st('s-cromo'))}</td><td>${fmt(Object.values(g.sh).reduce((a, b) => a + b, 0))}</td></tr>`; }).join('');
  const OS = { ios: 'iPhone / iPad', android: 'Android', desktop: 'Ordenador' }, SH = { cromo: 'Cromo compartido', guardar: 'Cromo guardado', app: 'Enlace de la app' };
  const TONE = { std: 'Estándar', kids: 'Con niños' };
  const hrs = Array.from({ length: 24 }, (_, h) => M.hr[h] || 0), hm = Math.max(1, ...hrs);
  const hours = hrs.map((v, h) => `<div class="col" title="${h}:00 · ${v} visitas"><i style="height:${v / hm * 100}%"></i><small>${h % 3 ? '' : h}</small></div>`).join('');
  const incs = M.inc.length ? (M.inc.reduce((a, b) => a + b, 0) / M.inc.length).toFixed(1).replace('.', ',') : '–';
  const tab = (k, t) => `<a href="?r=${k}" class="${(range || 'todo') === k ? 'on' : ''}">${t}</a>`;
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Centro de mando · El Botón de la Tregua</title><meta http-equiv="refresh" content="120">
<link href="https://fonts.googleapis.com/css2?family=Anton&family=Inter:wght@400;600;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}body{margin:0;background:#0b0a0a;color:#efe7d8;font:15px/1.4 Inter,system-ui,sans-serif;padding:22px 16px 60px;max-width:1100px;margin:auto}
h1{font:44px/1 Anton,Impact,sans-serif;letter-spacing:.5px;margin:4px 0 2px;text-transform:uppercase}h1 span{color:#e3271d}
h2{font:22px/1 Anton,Impact,sans-serif;text-transform:uppercase;letter-spacing:.5px;margin:0 0 12px;color:#efe7d8}
.top{font:800 11px Inter;letter-spacing:2px;color:#e3271d;text-transform:uppercase}.mut{color:#8c857a}
.tabs{display:flex;gap:6px;margin:16px 0 18px;flex-wrap:wrap}.tabs a{padding:7px 14px;border:1.5px solid #3a3532;color:#efe7d8;text-decoration:none;font-weight:800;font-size:13px;text-transform:uppercase}.tabs a.on{background:#e3271d;border-color:#e3271d}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}
.k{background:#171413;border:1px solid #2a2523;padding:14px}.k b{display:block;font:40px/1 Anton,Impact,sans-serif;color:#fff}.k span{font-size:12px;color:#a59d90;text-transform:uppercase;letter-spacing:1px;font-weight:600}.k.r b{color:#e3271d}
.card{background:#171413;border:1px solid #2a2523;padding:16px;margin-bottom:14px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}.grid .card{margin:0}
.bar,.fn{display:grid;grid-template-columns:minmax(120px,1.3fr) 2fr 56px 40px;gap:8px;align-items:center;margin:6px 0;font-size:13px}
.bar i,.fn i{display:block;height:14px;background:#e3271d;min-width:2px}.fn i{background:linear-gradient(90deg,#e3271d,#f5c81e)}.bar b,.fn b{text-align:right}.bar em,.fn em{color:#8c857a;font-style:normal;text-align:right}
.chart{display:flex;align-items:flex-end;gap:3px;height:160px;padding-bottom:18px}.col{flex:1;height:100%;position:relative;display:flex;align-items:flex-end;justify-content:center}
.col i{position:absolute;bottom:18px;width:100%;background:#3a3532}.col s{position:absolute;bottom:18px;width:60%;background:#e3271d}.col small{position:absolute;bottom:0;font-size:10px;color:#8c857a}
.chart.h .col i{background:#e3271d}.leg{font-size:12px;color:#a59d90}.leg i{display:inline-block;width:10px;height:10px;background:#3a3532;margin:0 4px 0 10px}.leg s{display:inline-block;width:10px;height:10px;background:#e3271d;margin:0 4px 0 10px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:7px 6px;border-bottom:1px solid #2a2523;text-align:right}th:first-child,td:first-child{text-align:left}th{color:#a59d90;font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.5px}
.foot{font-size:12px;color:#8c857a;margin-top:20px}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#3ccf5a;margin-right:6px;box-shadow:0 0 8px #3ccf5a}
@media(max-width:560px){h1{font-size:34px}.bar,.fn{grid-template-columns:1fr 1fr 44px 34px}}
</style></head><body>
<div class="top">GDN · Alto Mando · Acceso restringido</div>
<h1>Centro de <span>mando</span></h1>
<div class="mut"><span class="dot"></span>${live} ${live === 1 ? 'persona' : 'personas'} dentro ahora mismo (últimos 5 min)</div>
<nav class="tabs">${tab('hoy', 'Hoy')}${tab('7', '7 días')}${tab('30', '30 días')}${tab('todo', 'Todo')}</nav>
<div class="kpis">
<div class="k r"><b>${fmt(visit)}</b><span>Visitantes</span></div>
<div class="k"><b>${fmt(M.v)}</b><span>Visitas (aperturas)</span></div>
<div class="k"><b>${fmt(M.app.size)}</b><span>Usan la app instalada</span></div>
<div class="k r"><b>${fmt(games)}</b><span>Partidas empezadas</span></div>
<div class="k"><b>${fmt(M.al)}</b><span>Botonazos</span></div>
<div class="k"><b>${avgAl}</b><span>Botonazos por partida</span></div>
<div class="k"><b>${fmt(S('s-cromo'))}</b><span>Cromos finales</span></div>
<div class="k r"><b>${fmt(shTot)}</b><span>Compartidos</span></div>
</div>
<div class="card"><h2>Embudo</h2><p class="mut" style="margin:-6px 0 10px">Cuánta gente llega a cada paso (% sobre los que entraron).</p>${fun}</div>
<div class="card"><h2>Últimos 30 días</h2><div class="leg"><i></i>Visitantes<s></s>Partidas</div><div class="chart">${chart || '<p class="mut">Sin datos todavía.</p>'}</div></div>
<div class="grid">
<div class="card"><h2>Tipo de cumbre</h2>${bars(M.cum)}</div>
<div class="card"><h2>Comensales fichados</h2>${bars(M.ppl, k => k + (k === '20' ? ' o más' : '') + ' personas')}<p class="mut" style="margin:8px 0 0">Crisis por partida terminada: <b style="color:#efe7d8">${incs}</b></p></div>
<div class="card"><h2>Dispositivo</h2>${bars(M.os, k => OS[k] || k)}<h2 style="margin-top:18px">Tono</h2>${bars(M.tone, k => TONE[k] || k)}</div>
<div class="card"><h2>Compartidos</h2>${bars(M.sh, k => SH[k] || k)}<p class="mut" style="margin:8px 0 0">Instalaciones detectadas (Android/Chrome): <b style="color:#efe7d8">${fmt(M.ins)}</b></p></div>
<div class="card"><h2>De dónde vienen</h2>${bars(M.ref, k => k === 'directo' ? 'Directo / WhatsApp / app' : k.replace(/^utm:/, 'Campaña: '))}</div>
<div class="card"><h2>A qué hora entran</h2><div class="chart h">${hours}</div></div>
</div>
<div class="card"><h2>Día a día</h2><div style="overflow:auto"><table><tr><th>Día</th><th>Visitantes</th><th>Visitas</th><th>En app</th><th>Partidas</th><th>Botonazos</th><th>Cromos</th><th>Compartidos</th></tr>${rows || '<tr><td colspan="8" class="mut">Sin datos todavía.</td></tr>'}</table></div>
<p class="mut" style="margin:10px 0 0"><a href="/admin/export.csv" style="color:#e3271d">Descargar CSV</a></p></div>
<p class="foot">Medición anónima: sin cookies ni registro y sin guardar IPs. Un visitante = un dispositivo en un día (WhatsApp, Instagram, etc. llegan casi siempre como «Directo»; para separar campañas añade ?src=nombre al enlace). Hora de Madrid. Se actualiza cada 2 minutos.</p>
</body></html>`;
}
function csv() {
  const all = Object.keys(A.days).sort();
  return 'dia;visitantes;visitas;en_app;partidas;botonazos;cromos;compartidos\n' + all.map(d => { const g = A.days[d], st = k => g.steps[k] ? g.steps[k].size : 0;
    return [d, g.uv.size, g.v, g.app.size, st('s-dev'), g.al, st('s-cromo'), Object.values(g.sh).reduce((a, b) => a + b, 0)].join(';'); }).join('\n') + '\n';
}

http.createServer((req, res) => {
  const ip = String(req.headers['x-fwd'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/api/e' && req.method === 'POST') {
    let b = ''; req.on('data', c => { b += c; if (b.length > 2048) req.destroy(); });
    req.on('end', () => { record(b, ip, String(req.headers['user-agent'] || '')); res.writeHead(204, { 'Cache-Control': 'no-store' }); res.end(); });
    return;
  }
  if (url.pathname.startsWith('/admin')) {
    const H = { 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' };
    if (!process.env.ADMIN_PASSWORD) { res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Panel sin configurar: falta ADMIN_PASSWORD en el servidor.'); }
    if (url.pathname === '/admin/login' && req.method === 'POST') {
      let b = ''; req.on('data', c => { b += c; if (b.length > 1024) req.destroy(); });
      req.on('end', () => { const k = new URLSearchParams(b).get('k') || '';
        if (pwOK(k, ip)) { const exp = String(Date.now() + 30 * 864e5);
          res.writeHead(303, Object.assign(H, { Location: '/admin', 'Set-Cookie': `tadm=${exp}.${sign(exp)}; Path=/admin; Max-Age=${30 * 86400}; HttpOnly; Secure; SameSite=Lax` })); return res.end(); }
        res.writeHead(401, Object.assign(H, { 'Content-Type': 'text/html; charset=utf-8' })); res.end(login(true)); });
      return;
    }
    if (!cookieOK(req)) { res.writeHead(200, Object.assign(H, { 'Content-Type': 'text/html; charset=utf-8' })); return res.end(login(false)); }
    if (url.pathname === '/admin/export.csv') { res.writeHead(200, Object.assign(H, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="tregua-metricas.csv"' })); return res.end(csv()); }
    res.writeHead(200, Object.assign(H, { 'Content-Type': 'text/html; charset=utf-8' })); return res.end(page(url.searchParams.get('r')));
  }
  res.writeHead(404); res.end();
}).listen(PORT, '127.0.0.1', () => console.log('stats en :' + PORT + ', datos en ' + DIR));
setInterval(() => { const t = Date.now(); for (const [k, v] of A.live) if (t - v > 10 * 60e3) A.live.delete(k); }, 60e3);
