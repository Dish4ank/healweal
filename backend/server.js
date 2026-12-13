// HealWeal server: website + shared database + staff login + SMS OTP for patients.
// OTP: sends a 6-digit code by SMS, verifies it, and issues a short-lived patient token (JWT).
// Security: codes stored only as HMAC-SHA256, 5-minute expiry, 3 tries per code,
// 30 s resend cooldown, max 3 sends per 15 min per number (then 10 min lock), IP rate limit.

const path = require('path');
const fs = require('fs');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const db = require('./store');

const {
  PORT = 3000,
  OTP_SECRET,
  JWT_SECRET,
  SMS_PROVIDER = 'console',
  NODE_ENV = 'development',
} = process.env;

if (!OTP_SECRET || !JWT_SECRET || OTP_SECRET.length < 32 || JWT_SECRET.length < 32) {
  console.error('Set OTP_SECRET and JWT_SECRET (at least 32 characters each) in backend/.env');
  process.exit(1);
}
if (NODE_ENV === 'production' && SMS_PROVIDER === 'console') {
  console.error('SMS_PROVIDER=console only prints codes to the log. Choose msg91, fast2sms or twilio in production.');
  process.exit(1);
}

const OTP_TTL = 5 * 60e3;       // code valid 5 minutes
const RESEND_WAIT = 30e3;       // resend after 30 seconds
const MAX_TRIES = 3;            // wrong attempts per code
const MAX_SENDS = 3;            // codes per number per window
const SEND_WINDOW = 15 * 60e3;  // 15 minutes
const LOCK_TIME = 10 * 60e3;    // lock after too many sends

const PURPOSES = {
  records: 'open your medical records',
  booking: 'confirm your appointment',
  transfer: 'share your health file with another hospital',
};

// In-memory store. For more than one server instance, move this to Redis.
const store = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of store) {
    const busy = (v.lockUntil || 0) > now || (v.exp || 0) > now || (v.sends || []).some(t => now - t < SEND_WINDOW);
    if (!busy) store.delete(k);
  }
}, 60e3).unref();

const hmac = (mobile, code) => crypto.createHmac('sha256', OTP_SECRET).update(mobile + ':' + code).digest();
const validMobile = m => typeof m === 'string' && /^[6-9]\d{9}$/.test(m);

async function sendSms(mobile, code, purpose) {
  const text = `HealWeal: ${code} is your OTP to ${purpose}. Valid for 5 minutes. Never share it with anyone.`;
  switch (SMS_PROVIDER) {
    case 'console':
      console.log(`[DEV OTP] +91 ${mobile}: ${code}`);
      return;

    case 'msg91': {
      // MSG91 OTP API (DLT-approved OTP template needed). Check the current API in the MSG91 dashboard docs.
      const u = new URL('https://control.msg91.com/api/v5/otp');
      u.searchParams.set('template_id', process.env.MSG91_TEMPLATE_ID || '');
      u.searchParams.set('mobile', '91' + mobile);
      u.searchParams.set('otp', code);
      const r = await fetch(u, {
        method: 'POST',
        headers: { authkey: process.env.MSG91_AUTH_KEY || '', 'content-type': 'application/json' },
        body: '{}',
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.type === 'error') throw new Error('MSG91: ' + (j.message || r.status));
      return;
    }

    case 'fast2sms': {
      // Fast2SMS OTP route: sends "Your OTP is <code>" from their approved template.
      const r = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: { authorization: process.env.FAST2SMS_API_KEY || '', 'content-type': 'application/json' },
        body: JSON.stringify({ route: 'otp', variables_values: code, numbers: mobile }),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.return === false) throw new Error('Fast2SMS: ' + (j.message || r.status));
      return;
    }

    case 'twilio': {
      const sid = process.env.TWILIO_ACCOUNT_SID || '';
      const tok = process.env.TWILIO_AUTH_TOKEN || '';
      const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
        method: 'POST',
        headers: {
          authorization: 'Basic ' + Buffer.from(sid + ':' + tok).toString('base64'),
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ To: '+91' + mobile, From: process.env.TWILIO_FROM || '', Body: text }),
      });
      if (!r.ok) throw new Error('Twilio: ' + r.status + ' ' + (await r.text()).slice(0, 200));
      return;
    }

    default:
      throw new Error('Unknown SMS_PROVIDER: ' + SMS_PROVIDER);
  }
}

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
    },
  },
}));
const smallJson = express.json({ limit: '200kb' }), photoJson = express.json({ limit: '4mb' });
app.use((req, res, next) => (req.path === '/api/photo' ? photoJson : smallJson)(req, res, next));

// Per-IP limit on all OTP calls (on top of the per-number limits).
const otpLimiter = rateLimit({
  windowMs: 15 * 60e3,
  limit: 30,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { ok: false, error: 'Too many requests from this network. Please try again later.' },
});

// "ver" changes whenever index.html changes, so open pages know to reload themselves.
const pageVer = () => { try { return String(Math.round(fs.statSync(path.join(__dirname, '..', 'index.html')).mtimeMs)); } catch { return ''; } };
app.get('/api/health', (req, res) => { res.set('Cache-Control', 'no-store'); res.json({ ok: true, otp: true, store: true, provider: SMS_PROVIDER, ver: pageVer() }); });

app.post('/api/otp/send', otpLimiter, async (req, res) => {
  const { mobile, purpose } = req.body || {};
  if (!validMobile(mobile)) return res.status(400).json({ ok: false, error: 'Enter a valid 10-digit mobile number.' });

  const now = Date.now();
  const r = store.get(mobile) || { sends: [] };
  if ((r.lockUntil || 0) > now) {
    return res.status(429).json({ ok: false, error: `Too many OTP requests for this number. Try again in ${Math.ceil((r.lockUntil - now) / 60000)} min.` });
  }
  if (r.last && now - r.last < RESEND_WAIT) {
    return res.status(429).json({ ok: false, error: 'Please wait before requesting a new code.', resendIn: Math.ceil((r.last + RESEND_WAIT - now) / 1000) });
  }
  r.sends = r.sends.filter(t => now - t < SEND_WINDOW);
  if (r.sends.length >= MAX_SENDS) {
    Object.assign(r, { lockUntil: now + LOCK_TIME, sends: [], hash: null });
    store.set(mobile, r);
    return res.status(429).json({ ok: false, error: 'Too many OTP requests. This number is locked for 10 minutes.' });
  }

  const code = String(crypto.randomInt(100000, 1000000));
  try {
    await sendSms(mobile, code, PURPOSES[purpose] || PURPOSES.records);
  } catch (e) {
    console.error('SMS failed:', e.message);
    return res.status(502).json({ ok: false, error: 'Could not send the SMS right now. Please try again.' });
  }
  Object.assign(r, { hash: hmac(mobile, code), exp: now + OTP_TTL, tries: MAX_TRIES, last: now });
  r.sends.push(now);
  store.set(mobile, r);

  const out = { ok: true, expiresIn: OTP_TTL / 1000, resendIn: RESEND_WAIT / 1000 };
  if (SMS_PROVIDER === 'console') out.devCode = code; // local testing only; never in production
  res.json(out);
});

app.post('/api/otp/verify', otpLimiter, (req, res) => {
  const { mobile, code } = req.body || {};
  if (!validMobile(mobile) || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ ok: false, error: 'Enter all 6 digits.' });
  }
  const r = store.get(mobile);
  if (!r || !r.hash) return res.status(400).json({ ok: false, error: 'No active code. Tap Resend.' });
  if (Date.now() > r.exp) {
    r.hash = null;
    return res.status(400).json({ ok: false, error: 'This code has expired. Tap Resend.' });
  }
  if (crypto.timingSafeEqual(r.hash, hmac(mobile, code))) {
    r.hash = null;
    r.sends = [];
    const token = jwt.sign({ sub: mobile, typ: 'patient' }, JWT_SECRET, { expiresIn: '30m' });
    return res.json({ ok: true, token, expiresIn: 1800 });
  }
  r.tries -= 1;
  if (r.tries <= 0) {
    r.hash = null;
    return res.status(400).json({ ok: false, error: '3 wrong attempts. This code is blocked. Request a new one.', triesLeft: 0 });
  }
  res.status(400).json({ ok: false, error: `Wrong code. ${r.tries} attempt${r.tries === 1 ? '' : 's'} left.`, triesLeft: r.tries });
});

// Protect any patient API with this middleware.
function requireLogin(req, res, next) {
  const h = req.get('authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  try {
    req.mobile = jwt.verify(t, JWT_SECRET).sub;
    next();
  } catch {
    res.status(401).json({ ok: false, error: 'Please log in again with OTP.' });
  }
}
app.get('/api/me', requireLogin, (req, res) => res.json({ ok: true, mobile: req.mobile }));

// ---------------- Data API: hospitals, doctors, patient files ----------------
// Who sees what:
//   everyone      : hospitals, doctors, medicine stock, which appointment slots are taken
//   patient (OTP) : the above + their own file (profile, records, labs, appointments, transfers, prescriptions)
//   staff (login) : everything, and may change everything
const COLS = ['hosp', 'docs', 'patients', 'records', 'transfers', 'appts', 'rx', 'stock', 'labs', 'meta', 'photos', 'adm', 'breq', 'amb', 'pay'];
const PUBLIC = ['hosp', 'docs', 'stock', 'meta', 'photos'];
const OWN = { records: 'mob', labs: 'mob', appts: 'mob', transfers: 'mob', rx: 'mob', adm: 'mob', breq: 'mob', amb: 'mob', pay: 'mob' };
const ID_RE = /^[A-Za-z0-9_\-.~:@+]{1,150}$/;
const str = (v, n = 200) => (typeof v === 'string' ? v.trim().slice(0, n) : '');

function who(req) {
  const h = req.get('authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!t) return { role: 'public' };
  try {
    const p = jwt.verify(t, JWT_SECRET);
    if (p.typ === 'staff') return { role: p.role === 'admin' ? 'admin' : 'staff', user: p.sub, h: p.role === 'admin' ? '' : (p.h || '') };
    if (p.typ === 'patient') return { role: 'patient', mobile: p.sub };
  } catch {}
  return { role: 'public', bad: true };
}
const isStaff = w => w.role === 'staff' || w.role === 'admin';

const writeLimiter = rateLimit({
  windowMs: 15 * 60e3, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false,
  skip: req => isStaff(who(req)),
  message: { ok: false, error: 'Too many changes from this network. Please try again later.' },
});
const loginLimiter = rateLimit({
  windowMs: 15 * 60e3, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { ok: false, error: 'Too many login attempts. Try again in 15 minutes.' },
});

app.get('/api/data', (req, res) => {
  const w = who(req);
  if (w.bad) return res.status(401).json({ ok: false, error: 'Your login has expired. Please log in again.' });
  res.set('cache-control', 'no-store');
  const r = String(db.rev());
  if (req.query.rev === r + ':' + w.role + ':' + (w.mobile || '')) return res.json({ ok: true, same: true });
  const data = {};
  for (const c of COLS) {
    if (isStaff(w) || PUBLIC.includes(c)) data[c] = db.all(c);
    else if (w.role === 'patient') {
      data[c] = c === 'patients' ? db.all(c).filter(d => d.id === w.mobile)
        : db.all(c).filter(d => d.data[OWN[c]] === w.mobile);
      if (c === 'appts') data.slots = db.all('appts').filter(d => d.data.mob !== w.mobile).map(d => ({ id: d.id, data: { doc: d.data.doc, date: d.data.date, slot: d.data.slot } }));
    } else {
      data[c] = [];
      if (c === 'appts') data.slots = db.all('appts').map(d => ({ id: d.id, data: { doc: d.data.doc, date: d.data.date, slot: d.data.slot } }));
    }
  }
  res.json({ ok: true, rev: r + ':' + w.role + ':' + (w.mobile || ''), role: w.role, user: w.user || null, data });
});

// What a patient may create by themself (after OTP): an appointment, a lab booking, their profile.
function patientDoc(w, c, id, d) {
  if (c === 'appts') {
    const a = { doc: str(d.doc, 60), name: str(d.name, 80), mob: w.mobile, date: str(d.date, 10), slot: str(d.slot, 5), tok: str(d.tok, 20) };
    if (d.mob !== w.mobile || !/^\d{4}-\d{2}-\d{2}$/.test(a.date) || !/^\d{2}:\d{2}$/.test(a.slot) || !a.name) return null;
    if (!db.get('docs', a.doc)) return null;
    if (id !== (a.doc + '_' + a.date + '_' + a.slot.replace(':', '')).replace(/[^A-Za-z0-9_\-.~:@+]/g, '_')) return null;
    return a;
  }
  if (c === 'labs') {
    const l = { mob: w.mobile, name: str(d.name, 80), hosp: str(d.hosp, 60), test: str(d.test, 30), by: 'walk-in', date: str(d.date, 10), status: 'ordered' };
    if (d.mob !== w.mobile || !l.name || !db.get('hosp', l.hosp) || !/^[a-z0-9]{2,12}$/.test(l.test) || !/^L[A-Z0-9]{3,12}$/.test(id)) return null;
    return l;
  }
  if (c === 'breq') {
    const G = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'], by = new Date(d.by);
    const r = { mob: w.mobile, name: str(d.name, 80), hosp: str(d.hosp, 60), group: str(d.group, 3), units: Math.max(1, Math.min(10, Math.round(+d.units || 1))), by: isNaN(by) ? '' : by.toISOString(), need: str(d.need, 4), reason: str(d.reason, 160), status: 'new', ts: new Date().toISOString() };
    if (d.mob !== w.mobile || !r.name || !db.get('hosp', r.hosp) || !G.includes(r.group) || !r.by || !/^B[A-Z0-9]{3,14}$/.test(id)) return null;
    return r;
  }
  if (c === 'amb') {
    const T = ['accident', 'heart', 'breathing', 'pregnancy', 'stroke', 'other'], lat = +d.lat, lng = +d.lng;
    const r = { mob: w.mobile, name: str(d.name, 80), addr: str(d.addr, 200), land: str(d.land, 100), type: T.includes(d.type) ? d.type : 'other', hosp: db.get('hosp', str(d.hosp, 60)) ? str(d.hosp, 60) : '', people: Math.max(1, Math.min(9, Math.round(+d.people || 1))), status: 'new', ts: new Date().toISOString() };
    if (isFinite(lat) && isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180 && (lat || lng)) { r.lat = Math.round(lat * 1e5) / 1e5; r.lng = Math.round(lng * 1e5) / 1e5; }
    if (d.mob !== w.mobile || !r.name || (!r.addr && r.lat == null) || !/^A[A-Z0-9]{3,14}$/.test(id)) return null;
    return r;
  }
  if (c === 'pay') {
    const a = db.get('adm', str(d.adm, 30)), amt = Math.round(+d.amt || 0), ref = str(d.ref, 30).replace(/\s+/g, '');
    if (!a || a.mob !== w.mobile || d.mob !== w.mobile || !a.bill || amt < 1 || amt > a.bill.total - a.bill.paid || !/^[A-Za-z0-9]{6,30}$/.test(ref) || !/^P[A-Z0-9]{3,14}$/.test(id)) return null;
    return { mob: w.mobile, adm: str(d.adm, 30), hosp: a.h, name: a.name, amt, ref, status: 'new', ts: new Date().toISOString() };
  }
  if (c === 'patients' && id === w.mobile) return { name: str(d.name, 80), age: '', gender: '', blood: '', allergies: '' };
  return null;
}

// ---------------- Change history ----------------
// Every change made by hospital staff is written to a private log that admins (and that hospital's own staff) can read.
const FIELD = { name: 'name', addr: 'address', city: 'city', phone: 'phone', beds: 'bed counts', rates: 'room charges', fac: 'facilities', about: 'about text', floors: 'building structure', depts: 'departments', prices: 'price list', blood: 'blood bank stock', bm: 'bed status' };
const rs = n => '₹' + Math.round(+n || 0).toLocaleString('en-IN');
const WARD = { general: 'General ward', special: 'Special room', icu: 'ICU', vent: 'Ventilator' };
function describe(c, old, d, del) {
  if (del) return { hosp: 'Removed hospital ' + ((old && old.name) || ''), docs: 'Removed doctor ' + ((old && old.name) || ''), photos: 'Removed a photo', appts: 'Cancelled an appointment' }[c] || 'Removed an item from ' + c;
  if (c === 'hosp') {
    if (!old) return 'Added hospital ' + (d.name || '');
    const ch = Object.keys(FIELD).filter(k => JSON.stringify(old[k] ?? null) !== JSON.stringify(d[k] ?? null)).map(k => FIELD[k]);
    if (!ch.length) return '';
    if (ch.length === 1 && ch[0] === 'bed status') return '';
    return 'Changed hospital details: ' + ch.join(', ');
  }
  if (c === 'docs') return (old ? 'Edited doctor ' : 'Added doctor ') + (d.name || '');
  if (c === 'records') { if (old) return 'Edited record: ' + (d.title || ''); return d.type === 'bill' ? 'Added bill: ' + (d.title || '') + ' ' + rs(d.amount) + ' (+91 ' + d.mob + ')' : 'Added to health file of +91 ' + d.mob + ': ' + (d.title || ''); }
  if (c === 'adm') {
    if (!old) return 'Admitted ' + d.name + ' to ' + (WARD[d.ward] || d.ward) + ', bed ' + d.bed;
    if (old.status === 'in' && d.status === 'out') return 'Discharged ' + d.name + ', bill ' + rs(d.bill && d.bill.total) + ', paid ' + rs(d.bill && d.bill.paid);
    if (old.bill && d.bill && d.bill.paid !== old.bill.paid) return 'Recorded payment from ' + d.name + ': ' + rs(d.bill.paid - old.bill.paid);
    return 'Updated admission of ' + d.name;
  }
  if (c === 'breq') return old && old.status !== d.status ? 'Blood request ' + d.group + ' x' + d.units + ' for ' + d.name + ': ' + ({ ok: 'accepted', done: 'blood issued', no: 'not available' }[d.status] || d.status) : '';
  if (c === 'labs') return old ? 'Lab ' + (d.test || '') + ' for ' + (d.name || '') + ': ' + d.status : 'Ordered lab test ' + (d.test || '') + ' for ' + (d.name || '');
  if (c === 'rx') return old ? 'Updated prescription for +91 ' + d.mob : 'Wrote a prescription for +91 ' + d.mob;
  if (c === 'transfers') return old ? 'Transfer of +91 ' + d.mob + ': ' + d.status : 'Sent a transfer request for +91 ' + d.mob;
  if (c === 'stock') return 'Updated medicine stock: ' + (d ? d.name + ' ' + d.q + ' units' : '');
  if (c === 'amb') return old && old.status !== d.status ? 'Ambulance request from ' + d.name + ': ' + ({ ok: 'accepted', way: 'ambulance on the way', done: 'completed', no: 'cancelled' }[d.status] || d.status) : '';
  if (c === 'pay') return old && old.status !== d.status ? 'UPI payment ' + rs(d.amt) + ' from ' + d.name + ' (ref ' + d.ref + '): ' + (d.status === 'ok' ? 'confirmed' : 'rejected') : '';
  if (c === 'patients') return old ? 'Edited patient profile +91 ' + id_(d) : '';
  if (c === 'appts') return old ? 'Updated an appointment' : 'Booked an appointment for ' + (d.name || '');
  return '';
}
const id_ = d => d.mob || '';
async function audit(w, c, id, old, d, del) {
  try {
    if (!isStaff(w)) return;
    const text = describe(c, old, d, del);
    if (!text) return;
    const src = d || old || {}, h = c === 'hosp' ? id : (src.h || src.hosp || (c === 'stock' ? id : '') || w.h || '');
    const u = db.get('_users', w.user) || {};
    const lid = Date.now().toString(36).toUpperCase() + crypto.randomBytes(2).toString('hex').toUpperCase();
    await db.put('_log', lid, { ts: new Date().toISOString(), user: w.user, who: u.name || w.user, h, col: c, text: str(text, 300) });
  } catch (e) { console.error('Log failed:', e.message); }
}
app.get('/api/staff/log', (req, res) => {
  const w = who(req);
  if (!isStaff(w)) return res.status(401).json({ ok: false, error: 'Please log in first.' });
  const hq = w.h || str(req.query.h, 60);
  const L = db.all('_log').map(x => ({ id: x.id, ...x.data })).filter(x => !hq || x.h === hq).sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, Math.min(500, +req.query.limit || 200));
  res.json({ ok: true, log: L });
});

app.put('/api/doc/:col/:id', writeLimiter, async (req, res) => {
  const w = who(req), { col: c, id } = req.params, d = req.body && req.body.data;
  if (!COLS.includes(c) || !ID_RE.test(id) || !d || typeof d !== 'object' || Array.isArray(d)) return res.status(400).json({ ok: false, error: 'Bad request.' });
  const exists = !!db.get(c, id);
  if (req.query.create === '1' && exists) return res.status(409).json({ ok: false, error: 'Already taken.' });
  let body = d;
  if (isStaff(w)) {
    // Staff tied to one hospital may change only that hospital's details.
    if (c === 'hosp' && w.h && id !== w.h) return res.status(403).json({ ok: false, error: 'You can edit only your own hospital.' });
    // A new transfer needs the patient's OTP consent token for that mobile.
    if (c === 'transfers' && !exists) {
      let ok = false;
      try { const p = jwt.verify(req.get('x-consent') || '', JWT_SECRET); ok = p.typ === 'patient' && p.sub === d.mob; } catch {}
      if (!ok) return res.status(403).json({ ok: false, error: 'The patient must give OTP consent first.' });
    }
  } else if (w.role === 'patient') {
    if (exists) return c === 'patients' ? res.json({ ok: true, ignored: true }) : res.status(403).json({ ok: false, error: 'Only hospital staff can change this.' });
    body = patientDoc(w, c, id, d);
    if (!body) return res.status(403).json({ ok: false, error: 'Only hospital staff can change this.' });
  } else return res.status(401).json({ ok: false, error: 'Please log in first.' });
  const before = db.get(c, id);
  try { await db.put(c, id, body); res.json({ ok: true }); audit(w, c, id, before, body, false); }
  catch (e) { console.error('Write failed:', e.message); res.status(500).json({ ok: false, error: 'Could not save. Try again.' }); }
});

app.delete('/api/doc/:col/:id', writeLimiter, async (req, res) => {
  const w = who(req), { col: c, id } = req.params;
  if (!COLS.includes(c) || !ID_RE.test(id)) return res.status(400).json({ ok: false, error: 'Bad request.' });
  const cur = db.get(c, id);
  if (!isStaff(w) && !(w.role === 'patient' && c === 'appts' && cur && cur.mob === w.mobile)) return res.status(403).json({ ok: false, error: 'Only hospital staff can delete this.' });
  if (c === 'hosp' && w.role !== 'admin') return res.status(403).json({ ok: false, error: 'Only an admin can remove a hospital.' });
  try { await db.del(c, id); if (c === 'photos') await db.del('_img', id); res.json({ ok: true }); audit(w, c, id, cur, null, true); }
  catch (e) { console.error('Delete failed:', e.message); res.status(500).json({ ok: false, error: 'Could not delete. Try again.' }); }
});

// ---------------- Hospital photos ----------------
// Staff upload a photo (already shrunk in the browser); everyone can view it.
const KINDS = ['building', 'reception', 'general', 'special', 'icu', 'vent', 'ot', 'other'];
app.post('/api/photo', writeLimiter, async (req, res) => {
  const w = who(req);
  if (!isStaff(w)) return res.status(401).json({ ok: false, error: 'Only hospital staff can add photos.' });
  const b = req.body || {}, m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(b.data || '');
  if (!m) return res.status(400).json({ ok: false, error: 'Choose a JPG, PNG or WebP photo.' });
  if (Buffer.byteLength(m[2], 'base64') > 2.5e6) return res.status(413).json({ ok: false, error: 'Photo is too large.' });
  const h = str(b.h, 60);
  if (!db.get('hosp', h)) return res.status(400).json({ ok: false, error: 'Unknown hospital.' });
  if (w.h && h !== w.h) return res.status(403).json({ ok: false, error: 'You can add photos only for your own hospital.' });
  const id = 'P' + Date.now().toString(36).toUpperCase() + crypto.randomBytes(3).toString('hex').toUpperCase();
  const meta = { h, kind: KINDS.includes(b.kind) ? b.kind : 'other', cap: str(b.cap, 120), ts: Date.now() };
  try {
    await db.put('_img', id, { type: m[1], b64: m[2] });
    await db.put('photos', id, meta);
    res.json({ ok: true, id, meta });
    audit(w, 'photos', id, null, meta, false);
  } catch (e) { console.error('Photo save failed:', e.message); res.status(500).json({ ok: false, error: 'Could not save the photo.' }); }
});
app.get('/api/photo/:id', (req, res) => {
  const img = /^P[A-Z0-9]{6,30}$/.test(req.params.id) && db.get('_img', req.params.id);
  if (!img) return res.status(404).end();
  res.set({ 'content-type': img.type, 'cache-control': 'public, max-age=604800, immutable', 'x-content-type-options': 'nosniff' });
  res.send(Buffer.from(img.b64, 'base64'));
});

// ---------------- Staff accounts ----------------
const scrypt = (pass, salt) => new Promise((ok, no) => crypto.scrypt(pass, salt, 64, (e, k) => (e ? no(e) : ok(k))));
async function hashPass(pass) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + (await scrypt(pass, salt)).toString('hex'); }
async function checkPass(pass, saved) {
  const [s, h] = String(saved || '').split(':'); if (!s || !h) return false;
  const k = await scrypt(pass, Buffer.from(s, 'hex')); const want = Buffer.from(h, 'hex');
  return want.length === k.length && crypto.timingSafeEqual(want, k);
}
const USER_RE = /^[a-z0-9._-]{3,30}$/;
async function bootstrapAdmin() {
  if (db.all('_users').length) return;
  const u = (process.env.ADMIN_USER || '').toLowerCase(), p = process.env.ADMIN_PASSWORD || '';
  if (!USER_RE.test(u) || p.length < 10) { console.warn('No staff accounts yet. Set ADMIN_USER and ADMIN_PASSWORD (10+ characters) in .env and restart to create the first admin.'); return; }
  await db.put('_users', u, { hash: await hashPass(p), role: 'admin', name: 'Administrator' });
  console.log(`Created admin account "${u}". You can remove ADMIN_PASSWORD from .env now.`);
}

app.post('/api/staff/login', loginLimiter, async (req, res) => {
  const user = str((req.body || {}).user, 30).toLowerCase(), pass = (req.body || {}).pass;
  const rec = USER_RE.test(user) && db.get('_users', user);
  const ok = typeof pass === 'string' && pass.length <= 200 && (await checkPass(pass, rec ? rec.hash : 'aa:' + '0'.repeat(128)));
  if (!rec || !ok) return res.status(401).json({ ok: false, error: 'Wrong username or password.' });
  const token = jwt.sign({ sub: user, typ: 'staff', role: rec.role, h: rec.h || '' }, JWT_SECRET, { expiresIn: '12h' });
  res.json({ ok: true, token, role: rec.role, name: rec.name || user, h: rec.h || '' });
  db.put('_log', Date.now().toString(36).toUpperCase() + crypto.randomBytes(2).toString('hex').toUpperCase(), { ts: new Date().toISOString(), user, who: rec.name || user, h: rec.h || '', col: 'login', text: 'Logged in' }).catch(() => {});
});

const requireAdmin = (req, res, next) => (who(req).role === 'admin' ? next() : res.status(403).json({ ok: false, error: 'Only an admin can manage staff accounts.' }));
app.get('/api/staff/users', requireAdmin, (req, res) => res.json({ ok: true, users: db.all('_users').map(u => ({ user: u.id, role: u.data.role, name: u.data.name || '', h: u.data.h || '' })) }));
// Any logged-in staff member can change their own password (old password needed).
app.post('/api/staff/password', loginLimiter, async (req, res) => {
  const w = who(req), b = req.body || {};
  if (!isStaff(w)) return res.status(401).json({ ok: false, error: 'Please log in first.' });
  const rec = db.get('_users', w.user);
  if (!rec || typeof b.old !== 'string' || !(await checkPass(b.old, rec.hash))) return res.status(403).json({ ok: false, error: 'Your current password is wrong.' });
  if (typeof b.pass !== 'string' || b.pass.length < 10 || b.pass.length > 200) return res.status(400).json({ ok: false, error: 'New password must be at least 10 characters.' });
  await db.put('_users', w.user, { ...rec, hash: await hashPass(b.pass) });
  db.put('_log', Date.now().toString(36).toUpperCase() + crypto.randomBytes(2).toString('hex').toUpperCase(), { ts: new Date().toISOString(), user: w.user, who: rec.name || w.user, h: rec.h || '', col: 'login', text: 'Changed own password' }).catch(() => {});
  res.json({ ok: true });
});

app.post('/api/staff/users', requireAdmin, async (req, res) => {
  const b = req.body || {}, user = str(b.user, 30).toLowerCase(), role = b.role === 'admin' ? 'admin' : 'staff';
  if (!USER_RE.test(user)) return res.status(400).json({ ok: false, error: 'Username: 3–30 small letters, digits, dot, dash or underscore.' });
  if (typeof b.pass !== 'string' || b.pass.length < 10 || b.pass.length > 200) return res.status(400).json({ ok: false, error: 'Password must be at least 10 characters.' });
  await db.put('_users', user, { hash: await hashPass(b.pass), role, name: str(b.name, 80), h: db.get('hosp', str(b.h, 60)) ? str(b.h, 60) : '' });
  res.json({ ok: true });
});
app.delete('/api/staff/users/:user', requireAdmin, async (req, res) => {
  const u = String(req.params.user).toLowerCase();
  if (u === who(req).user) return res.status(400).json({ ok: false, error: 'You cannot delete your own account.' });
  await db.del('_users', u); res.json({ ok: true });
});

// Serve only the website page (never the backend folder or .env).
// ---------------- Reminders, QR codes and backups ----------------
// Plain text SMS (appointment reminders). OTP-only routes (MSG91 OTP, Fast2SMS OTP) cannot send free text,
// so those need a separate DLT-approved reminder template before reminders can go out by SMS.
async function sendText(mobile, text) {
  if (SMS_PROVIDER === 'console') { console.log(`[DEV SMS] +91 ${mobile}: ${text}`); return 'printed in the server log (test mode)'; }
  if (SMS_PROVIDER === 'twilio') {
    const sid = process.env.TWILIO_ACCOUNT_SID || '', tok = process.env.TWILIO_AUTH_TOKEN || '';
    const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, { method: 'POST', headers: { authorization: 'Basic ' + Buffer.from(sid + ':' + tok).toString('base64'), 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ To: '+91' + mobile, From: process.env.TWILIO_FROM || '', Body: text }) });
    if (!r.ok) throw new Error('Twilio: ' + r.status);
    return 'sent by SMS';
  }
  throw new Error('Reminder SMS needs a DLT reminder template for ' + SMS_PROVIDER + '. Use the WhatsApp button for now.');
}
const istDay = (plus = 0) => new Date(Date.now() + 5.5 * 3600e3 + plus * 864e5).toISOString().slice(0, 10);
function remindText(a) {
  const d = db.get('docs', a.doc) || {}, h = db.get('hosp', d.h) || {};
  return `HealWeal reminder: ${a.name}, your appointment with ${d.name || 'the doctor'} at ${h.name || 'the hospital'} is on ${a.date} at ${a.slot}. Token ${a.tok || ''}. Please come 15 minutes early.`;
}
async function remind(id, by) {
  const a = db.get('appts', id); if (!a) throw new Error('Appointment not found');
  const how = await sendText(a.mob, remindText(a));
  await db.put('appts', id, { ...a, rem: new Date().toISOString(), remBy: by });
  return how;
}
app.post('/api/staff/remind', writeLimiter, async (req, res) => {
  const w = who(req); if (!isStaff(w)) return res.status(401).json({ ok: false, error: 'Please log in first.' });
  const ids = Array.isArray(req.body && req.body.ids) ? req.body.ids.slice(0, 100).map(x => str(x, 80)) : [], out = [];
  for (const id of ids) {
    const a = db.get('appts', id), d = a && db.get('docs', a.doc);
    if (!a) { out.push({ id, ok: false, error: 'Not found' }); continue; }
    if (w.h && d && d.h !== w.h) { out.push({ id, ok: false, error: 'Not your hospital' }); continue; }
    try { out.push({ id, ok: true, how: await remind(id, (db.get('_users', w.user) || {}).name || w.user) }); }
    catch (e) { out.push({ id, ok: false, error: e.message }); }
  }
  res.json({ ok: true, results: out });
});
// Automatic reminders: after 6 pm (India time) send one reminder for every appointment tomorrow that has none yet.
async function autoRemind() {
  const now = new Date(Date.now() + 5.5 * 3600e3); if (now.getUTCHours() < 18) return;
  const tm = istDay(1);
  for (const { id, data } of db.all('appts')) if (data.date === tm && !data.rem) { try { await remind(id, 'Automatic'); } catch (e) { console.warn('Reminder not sent:', e.message); return; } }
}
// UPI QR code as an SVG picture (only for upi:// payment links).
let QR = null; try { QR = require('qrcode'); } catch { }
app.get('/api/qr', (req, res) => {
  const d = String(req.query.d || '');
  if (!QR || !/^upi:\/\/pay\?/.test(d) || d.length > 400) return res.status(400).json({ ok: false, error: 'Bad QR request' });
  QR.toString(d, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' }, (e, svg) => { if (e) return res.status(500).end(); res.set('Content-Type', 'image/svg+xml').set('Cache-Control', 'public, max-age=86400').send(svg); });
});
// Full backup (admins only). Passwords are never included.
function backupData() {
  const out = { app: 'HealWeal', exportedAt: new Date().toISOString(), data: {} };
  for (const c of [...COLS, '_log']) { const o = {}; db.all(c).forEach(d => { o[d.id] = d.data; }); out.data[c] = o; }
  out.data._users = Object.fromEntries(db.all('_users').map(u => [u.id, { role: u.data.role, name: u.data.name || '', h: u.data.h || '' }]));
  return out;
}
app.get('/api/staff/backup', requireAdmin, (req, res) => {
  res.set('Content-Disposition', `attachment; filename="healweal-backup-${istDay()}.json"`).set('Cache-Control', 'no-store');
  res.json(backupData());
});
// Automatic daily backup copy on this computer/server (keeps the last 14 days).
const BK = path.join(__dirname, 'data', 'backups');
function autoBackup() {
  try {
    fs.mkdirSync(BK, { recursive: true });
    const f = path.join(BK, `healweal-${istDay()}.json`);
    if (!fs.existsSync(f)) fs.writeFileSync(f, JSON.stringify(backupData()));
    fs.readdirSync(BK).filter(n => /^healweal-\d{4}-\d{2}-\d{2}\.json$/.test(n)).sort().slice(0, -14).forEach(n => fs.unlinkSync(path.join(BK, n)));
  } catch (e) { console.warn('Backup not written:', e.message); }
}
app.get('/api/staff/backup/info', requireAdmin, (req, res) => {
  let files = []; try { files = fs.readdirSync(BK).filter(n => n.endsWith('.json')).sort().reverse(); } catch { }
  res.json({ ok: true, files: files.slice(0, 14) });
});

// Always send the newest page: browsers must check for a fresh copy every time.
app.get(['/', '/index.html'], (req, res) => { res.set('Cache-Control', 'no-cache, no-store, must-revalidate'); res.sendFile(path.join(__dirname, '..', 'index.html'), { cacheControl: false, lastModified: false, etag: false }); });
for (const f of ['logo-full.png', 'logo-icon.png']) app.get('/' + f, (req, res) => res.sendFile(path.join(__dirname, '..', f)));
app.use((req, res) => res.status(404).json({ ok: false, error: 'Not found' }));

db.init().then(async name => {
  await bootstrapAdmin();
  if (process.env.SEED_ON_EMPTY === '1' && !db.all('hosp').length && !db.all('docs').length) {
    for (const { path: p, data } of require('./seed-data.json')) { const [c, id] = p.split('/'); await db.put(c, id, data); }
    console.log('Database was empty: loaded the HealWeal sample hospitals and doctors.');
  }
  autoBackup(); setInterval(autoBackup, 3 * 3600e3); setInterval(() => autoRemind().catch(() => { }), 30 * 60e3);
  const server = app.listen(PORT, () => console.log(`HealWeal running on http://localhost:${PORT} (SMS: ${SMS_PROVIDER}, data: ${name}, ${db.count()} documents)`));
  const stop = () => server.close(() => Promise.resolve(db.close()).finally(() => process.exit(0)));
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
}).catch(e => { console.error('Could not open the database:', e.message); process.exit(1); });
