const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'ims-secret-key-2024';

const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
const db = new Database(path.join(dataDir, 'ims.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    yard TEXT NOT NULL DEFAULT 'ALL',
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS rigs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    last_no INTEGER NOT NULL DEFAULT 13440,
    yard TEXT NOT NULL DEFAULT 'ALL',
    updated_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    barno INTEGER NOT NULL,
    rig_id TEXT NOT NULL,
    rig_name TEXT NOT NULL,
    username TEXT NOT NULL,
    yard TEXT NOT NULL,
    data TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    confirmed_by TEXT DEFAULT NULL,
    confirmed_at TEXT DEFAULT NULL,
    pending_edit_data TEXT DEFAULT NULL,
    pending_edit_at TEXT DEFAULT NULL,
    pending_edit_by TEXT DEFAULT NULL,
    to_yard TEXT DEFAULT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS goods_catalog (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    unit TEXT DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_user TEXT NOT NULL,
    to_user TEXT NOT NULL,
    message TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'info',
    archive_id INTEGER DEFAULT NULL,
    is_read INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
  );
`);

// migrations
[
  "ALTER TABLE archives ADD COLUMN status TEXT NOT NULL DEFAULT 'draft'",
  "ALTER TABLE archives ADD COLUMN confirmed_by TEXT DEFAULT NULL",
  "ALTER TABLE archives ADD COLUMN confirmed_at TEXT DEFAULT NULL",
  "ALTER TABLE archives ADD COLUMN pending_edit_data TEXT DEFAULT NULL",
  "ALTER TABLE archives ADD COLUMN pending_edit_at TEXT DEFAULT NULL",
  "ALTER TABLE archives ADD COLUMN pending_edit_by TEXT DEFAULT NULL",
  "ALTER TABLE archives ADD COLUMN to_yard TEXT DEFAULT NULL",
  "ALTER TABLE notifications ADD COLUMN type TEXT NOT NULL DEFAULT 'info'",
  "ALTER TABLE notifications ADD COLUMN archive_id INTEGER DEFAULT NULL",
].forEach(sql => { try { db.exec(sql); } catch(e) {} });

// seed
if (!db.prepare('SELECT id FROM users WHERE username=?').get('admin')) {
  db.prepare('INSERT INTO users (username,password,role,yard) VALUES (?,?,?,?)').run('admin', bcrypt.hashSync('admin1234',10), 'admin', 'ALL');
}
if (!db.prepare('SELECT COUNT(*) as c FROM rigs').get().c) {
  db.prepare('INSERT INTO rigs (id,name,last_no,yard) VALUES (?,?,?,?)').run('P21','P21 — یارد مرکزی اهواز - ابزار در گردش',13440,'اهواز');
  db.prepare('INSERT INTO rigs (id,name,last_no,yard) VALUES (?,?,?,?)').run('P31','P31 — یارد مرکزی اهواز - ابزار در گردش',13440,'اهواز');
}

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function auth(req, res, next) {
  const token = req.cookies.ims_token || req.headers['authorization']?.replace('Bearer ','');
  if (!token) return res.status(401).json({ error: 'لطفاً وارد شوید' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'توکن نامعتبر' }); }
}
function adminOnly(req, res, next) {
  const u = db.prepare('SELECT role FROM users WHERE id=?').get(req.user.id);
  if (u?.role !== 'admin') return res.status(403).json({ error: 'فقط ادمین' });
  next();
}
function getUser(id) { return db.prepare('SELECT * FROM users WHERE id=?').get(id); }
function log(username, action, detail='') {
  try { db.prepare('INSERT INTO activity_logs (username,action,detail) VALUES (?,?,?)').run(username, action, detail); } catch(e) {}
}
function notify(from, to, message, type='info', archiveId=null) {
  if (!to || !message) return;
  db.prepare('INSERT INTO notifications (from_user,to_user,message,type,archive_id) VALUES (?,?,?,?,?)').run(from, to, message, type, archiveId);
}
function notifyYard(from, toYard, message, type='info', archiveId=null) {
  const targets = db.prepare("SELECT username FROM users WHERE (yard=? OR yard='ALL') AND username!=?").all(toYard, from);
  const list = targets.length ? targets : db.prepare("SELECT username FROM users WHERE role='admin' AND username!=?").all(from);
  list.forEach(t => notify(from, t.username, message, type, archiveId));
}

// ===== AUTH =====
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: 'نام کاربری یا رمز عبور اشتباه است' });
  const token = jwt.sign({ id:user.id, username:user.username, role:user.role, yard:user.yard }, JWT_SECRET, { expiresIn:'8h' });
  res.cookie('ims_token', token, { httpOnly:true, sameSite:'strict' });
  log(username, 'login', 'ورود');
  res.json({ success:true, username:user.username, role:user.role, yard:user.yard });
});
app.post('/api/logout', auth, (req, res) => {
  const u = getUser(req.user.id);
  if (u) log(u.username, 'logout', 'خروج');
  res.clearCookie('ims_token');
  res.json({ success:true });
});
app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT username,role,yard FROM users WHERE id=?').get(req.user.id);
  if (!user) return res.status(401).json({ error: 'کاربر یافت نشد' });
  const unread = db.prepare('SELECT COUNT(*) as c FROM notifications WHERE to_user=? AND is_read=0').get(user.username);
  res.json({ ...user, unread_notifs: unread.c });
});
app.put('/api/me/password', auth, (req, res) => {
  const { old_password, new_password } = req.body;
  if (!old_password || !new_password || new_password.length < 4)
    return res.status(400).json({ error: 'رمز جدید باید حداقل ۴ کاراکتر باشد' });
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!bcrypt.compareSync(old_password, user.password))
    return res.status(400).json({ error: 'رمز فعلی اشتباه است' });
  db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(new_password,10), req.user.id);
  log(user.username, 'change_password', 'تغییر رمز');
  res.json({ success:true });
});

// ===== USERS =====
app.get('/api/users', auth, adminOnly, (req, res) => {
  res.json(db.prepare('SELECT id,username,role,yard,created_at FROM users ORDER BY id').all());
});
app.post('/api/users', auth, adminOnly, (req, res) => {
  const { username, password, role, yard } = req.body;
  if (!username || !password || username.length < 3 || password.length < 4)
    return res.status(400).json({ error: 'اطلاعات ناقص یا کوتاه' });
  if (db.prepare('SELECT id FROM users WHERE username=?').get(username))
    return res.status(409).json({ error: 'این نام کاربری قبلاً ثبت شده' });
  const r = db.prepare('INSERT INTO users (username,password,role,yard) VALUES (?,?,?,?)').run(username, bcrypt.hashSync(password,10), role==='admin'?'admin':'user', yard||'ALL');
  const adm = getUser(req.user.id);
  log(adm?.username||'?', 'add_user', `افزودن: ${username}`);
  res.json({ success:true, id:r.lastInsertRowid, username, role:role==='admin'?'admin':'user', yard:yard||'ALL' });
});
app.delete('/api/users/:id', auth, adminOnly, (req, res) => {
  const id = parseInt(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'نمی‌توانید حساب خود را حذف کنید' });
  const user = db.prepare('SELECT username FROM users WHERE id=?').get(id);
  if (!user) return res.status(404).json({ error: 'کاربر یافت نشد' });
  db.prepare('DELETE FROM users WHERE id=?').run(id);
  log(getUser(req.user.id)?.username||'?', 'delete_user', `حذف: ${user.username}`);
  res.json({ success:true });
});
app.put('/api/users/:id/password', auth, adminOnly, (req, res) => {
  const { password } = req.body;
  if (!password || password.length < 4) return res.status(400).json({ error: 'رمز باید حداقل ۴ کاراکتر باشد' });
  db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(password,10), parseInt(req.params.id));
  res.json({ success:true });
});
app.put('/api/users/:id/yard', auth, adminOnly, (req, res) => {
  const { yard } = req.body;
  if (!yard) return res.status(400).json({ error: 'یارد الزامی' });
  db.prepare('UPDATE users SET yard=? WHERE id=?').run(yard, parseInt(req.params.id));
  res.json({ success:true });
});

// ===== RIGS =====
app.get('/api/rigs', auth, (req, res) => {
  const u = getUser(req.user.id);
  const rigs = (u?.role==='admin' || u?.yard==='ALL')
    ? db.prepare('SELECT * FROM rigs ORDER BY id').all()
    : db.prepare('SELECT * FROM rigs WHERE yard=? OR yard=? ORDER BY id').all(u?.yard,'ALL');
  res.json(rigs);
});
app.post('/api/rigs', auth, adminOnly, (req, res) => {
  const { id, name, last_no, yard } = req.body;
  if (!id || !name) return res.status(400).json({ error: 'کد و نام دکل الزامی' });
  if (db.prepare('SELECT id FROM rigs WHERE id=?').get(id.toUpperCase()))
    return res.status(409).json({ error: 'این دکل قبلاً ثبت شده' });
  db.prepare('INSERT INTO rigs (id,name,last_no,yard) VALUES (?,?,?,?)').run(id.toUpperCase(), name.trim(), parseInt(last_no)||13440, yard||'ALL');
  res.json({ success:true });
});
app.put('/api/rigs/:id/name', auth, adminOnly, (req, res) => {
  if (!req.body.name) return res.status(400).json({ error: 'نام الزامی' });
  db.prepare("UPDATE rigs SET name=?, updated_at=datetime('now') WHERE id=?").run(req.body.name.trim(), req.params.id);
  res.json({ success:true });
});
app.delete('/api/rigs/:id', auth, adminOnly, (req, res) => {
  if (db.prepare('SELECT COUNT(*) as c FROM rigs').get().c <= 1)
    return res.status(400).json({ error: 'حداقل یک دکل باید باقی بماند' });
  db.prepare('DELETE FROM rigs WHERE id=?').run(req.params.id);
  res.json({ success:true });
});
app.post('/api/rigs/:id/next', auth, (req, res) => {
  const rig = db.prepare('SELECT * FROM rigs WHERE id=?').get(req.params.id);
  if (!rig) return res.status(404).json({ error: 'دکل یافت نشد' });
  const u = getUser(req.user.id);
  if (u?.role!=='admin' && u?.yard!=='ALL' && rig.yard!==u?.yard && rig.yard!=='ALL')
    return res.status(403).json({ error: 'دسترسی به این دکل ندارید' });
  const newNo = rig.last_no + 1;
  db.prepare("UPDATE rigs SET last_no=?, updated_at=datetime('now') WHERE id=?").run(newNo, rig.id);
  log(u?.username||'?', 'new_barnameh', `بارنامه ${newNo} دکل ${rig.id}`);
  res.json({ last_no: newNo });
});

// ===== ARCHIVES =====
// ذخیره/آپدیت بارنامه — یک رکورد per (barno, rig_id)
app.post('/api/archives', auth, (req, res) => {
  const { barno, rig_id, rig_name, data, to_yard } = req.body;
  if (!barno || !rig_id || !data) return res.status(400).json({ error: 'اطلاعات ناقص' });
  const u = getUser(req.user.id);
  const existing = db.prepare('SELECT * FROM archives WHERE barno=? AND rig_id=?').get(barno, rig_id);

  if (existing) {
    // بارنامه تایید شده — نمی‌توان مستقیم ویرایش کرد
    if (existing.status === 'confirmed') {
      return res.status(423).json({
        error: 'بارنامه تایید شده است',
        locked: true,
        archive_id: existing.id
      });
    }
    db.prepare("UPDATE archives SET data=?, rig_name=?, to_yard=?, updated_at=datetime('now'), status=CASE WHEN status='pending_confirm' THEN 'sent' ELSE status END WHERE barno=? AND rig_id=?")
      .run(JSON.stringify(data), rig_name||rig_id, to_yard||existing.to_yard||null, barno, rig_id);
    res.json({ success:true, id:existing.id, updated:true });
  } else {
    const r = db.prepare("INSERT INTO archives (barno,rig_id,rig_name,username,yard,data,status,to_yard) VALUES (?,?,?,?,?,?,'draft',?)")
      .run(barno, rig_id, rig_name||rig_id, u?.username, u?.yard, JSON.stringify(data), to_yard||null);
    res.json({ success:true, id:r.lastInsertRowid, updated:false });
  }
});

// لیست آرشیو
app.get('/api/archives', auth, (req, res) => {
  const u = getUser(req.user.id);
  const isAdmin = u?.role==='admin' || u?.yard==='ALL';
  const { rig_id, barno, q, date_from, date_to, driver, loadplace } = req.query;

  // کاربر عادی: بارنامه‌هایی که خودش فرستاده یا یاردش دریافت‌کننده است
  let sql = 'SELECT id,barno,rig_id,rig_name,username,yard,to_yard,status,confirmed_by,confirmed_at,created_at,updated_at,data FROM archives WHERE 1=1';
  const params = [];

  if (!isAdmin) {
    sql += ' AND (username=? OR to_yard=?)';
    params.push(u?.username, u?.yard);
  }
  if (rig_id)   { sql += ' AND rig_id=?'; params.push(rig_id); }
  if (barno)    { sql += ' AND barno=?'; params.push(parseInt(barno)); }
  if (q)        { sql += ' AND (rig_name LIKE ? OR CAST(barno AS TEXT) LIKE ? OR json_extract(data,"$.f_driver") LIKE ? OR json_extract(data,"$.f_loadplace") LIKE ?)'; params.push('%'+q+'%','%'+q+'%','%'+q+'%','%'+q+'%'); }
  if (date_from){ sql += ' AND date(created_at)>=?'; params.push(date_from); }
  if (date_to)  { sql += ' AND date(created_at)<=?'; params.push(date_to); }
  if (driver)   { sql += ' AND json_extract(data,"$.f_driver") LIKE ?'; params.push('%'+driver+'%'); }
  if (loadplace){ sql += ' AND json_extract(data,"$.f_loadplace") LIKE ?'; params.push('%'+loadplace+'%'); }
  if (req.query.status) { sql += ' AND status=?'; params.push(req.query.status); }

  sql += ' ORDER BY created_at DESC LIMIT 300';
  const rows = db.prepare(sql).all(...params);
  res.json(rows.map(r => ({
    ...r,
    _driver: (() => { try { return JSON.parse(r.data).f_driver||''; } catch(e){return '';} })(),
    _loadplace: (() => { try { return JSON.parse(r.data).f_loadplace||''; } catch(e){return '';} })()
  })));
});

// آمار
app.get('/api/archives/stats', auth, (req, res) => {
  const u = getUser(req.user.id);
  const isAdmin = u?.role==='admin' || u?.yard==='ALL';
  const w = isAdmin ? '' : `AND username='${u?.username}'`;
  const byRig = db.prepare(`SELECT rig_name,rig_id,COUNT(*) as cnt FROM archives WHERE 1=1 ${w} GROUP BY rig_id ORDER BY cnt DESC`).all();
  const byUser = isAdmin ? db.prepare('SELECT username,COUNT(*) as cnt FROM archives GROUP BY username ORDER BY cnt DESC').all() : [];
  const byMonth = db.prepare(`SELECT substr(created_at,1,7) as month,COUNT(*) as cnt FROM archives WHERE 1=1 ${w} GROUP BY month ORDER BY month DESC LIMIT 12`).all();
  const total = db.prepare(`SELECT COUNT(*) as cnt FROM archives WHERE 1=1 ${w}`).get();
  const byStatus = db.prepare(`SELECT status,COUNT(*) as cnt FROM archives WHERE 1=1 ${w} GROUP BY status`).all();
  res.json({ byRig, byUser, byMonth, total:total.cnt, byStatus });
});

// یک بارنامه
app.get('/api/archives/:id', auth, (req, res) => {
  const u = getUser(req.user.id);
  const row = db.prepare('SELECT * FROM archives WHERE id=?').get(parseInt(req.params.id));
  if (!row) return res.status(404).json({ error: 'بارنامه یافت نشد' });
  // ادمین، صادرکننده، یا یارد دریافت‌کننده می‌تونن ببینن
  const canView = u?.role==='admin' || u?.yard==='ALL' || row.username===u?.username || row.to_yard===u?.yard;
  if (!canView) return res.status(403).json({ error: 'دسترسی ندارید' });
  res.json({ ...row, data:JSON.parse(row.data), pending_edit_data: row.pending_edit_data ? JSON.parse(row.pending_edit_data) : null });
});

// ویرایش بارنامه
app.put('/api/archives/:id', auth, (req, res) => {
  const u = getUser(req.user.id);
  const row = db.prepare('SELECT * FROM archives WHERE id=?').get(parseInt(req.params.id));
  if (!row) return res.status(404).json({ error: 'بارنامه یافت نشد' });

  const canEdit = u?.role==='admin' || row.username===u?.username;
  if (!canEdit) return res.status(403).json({ error: 'فقط صادرکننده یا ادمین می‌تواند ویرایش کند' });

  const { data } = req.body;

  if (row.status === 'confirmed') {
    // بارنامه تایید شده — ویرایش به صورت pending
    db.prepare("UPDATE archives SET pending_edit_data=?, pending_edit_by=?, pending_edit_at=datetime('now'), status='pending_confirm', updated_at=datetime('now') WHERE id=?")
      .run(JSON.stringify(data), u?.username, row.id);
    // نوتیف به دریافت‌کننده برای تایید مجدد
    if (row.to_yard) {
      notifyYard(u?.username, row.to_yard,
        `✏️ بارنامه شماره ${row.barno} ویرایش شده است. لطفاً تغییرات را بررسی و تایید کنید.`,
        'edit_request', row.id);
    }
    log(u?.username, 'edit_archive_request', `درخواست ویرایش بارنامه ${row.barno}`);
    res.json({ success:true, status:'pending_confirm' });
  } else {
    // بارنامه تایید نشده — مستقیم ویرایش
    db.prepare("UPDATE archives SET data=?, updated_at=datetime('now') WHERE id=?").run(JSON.stringify(data), row.id);
    log(u?.username, 'edit_archive', `ویرایش بارنامه ${row.barno}`);
    res.json({ success:true, status:row.status });
  }
});

// تایید بارنامه توسط دریافت‌کننده
app.post('/api/archives/:id/confirm', auth, (req, res) => {
  const u = getUser(req.user.id);
  const row = db.prepare('SELECT * FROM archives WHERE id=?').get(parseInt(req.params.id));
  if (!row) return res.status(404).json({ error: 'بارنامه یافت نشد' });

  const canConfirm = u?.role==='admin' || u?.yard==='ALL' || row.to_yard===u?.yard;
  if (!canConfirm) return res.status(403).json({ error: 'شما دریافت‌کننده این بارنامه نیستید' });

  if (row.status === 'pending_confirm' && row.pending_edit_data) {
    // تایید ویرایش: اعمال داده جدید
    db.prepare("UPDATE archives SET data=pending_edit_data, pending_edit_data=NULL, pending_edit_by=NULL, pending_edit_at=NULL, status='confirmed', confirmed_by=?, confirmed_at=datetime('now'), updated_at=datetime('now') WHERE id=?")
      .run(u?.username, row.id);
    notify('system', row.username, `✅ ویرایش بارنامه شماره ${row.barno} توسط ${u?.username} تایید شد.`, 'confirm', row.id);
  } else {
    db.prepare("UPDATE archives SET status='confirmed', confirmed_by=?, confirmed_at=datetime('now'), updated_at=datetime('now') WHERE id=?")
      .run(u?.username, row.id);
    notify('system', row.username, `✅ بارنامه شماره ${row.barno} توسط ${u?.username} تایید شد.`, 'confirm', row.id);
  }

  log(u?.username, 'confirm_archive', `تایید بارنامه ${row.barno}`);
  res.json({ success:true });
});

// رد ویرایش توسط دریافت‌کننده
app.post('/api/archives/:id/reject-edit', auth, (req, res) => {
  const u = getUser(req.user.id);
  const row = db.prepare('SELECT * FROM archives WHERE id=?').get(parseInt(req.params.id));
  if (!row) return res.status(404).json({ error: 'بارنامه یافت نشد' });
  const canReject = u?.role==='admin' || u?.yard==='ALL' || row.to_yard===u?.yard;
  if (!canReject) return res.status(403).json({ error: 'دسترسی ندارید' });

  const { reason } = req.body;
  db.prepare("UPDATE archives SET pending_edit_data=NULL, pending_edit_by=NULL, pending_edit_at=NULL, status='confirmed', updated_at=datetime('now') WHERE id=?")
    .run(row.id);
  notify('system', row.username, `❌ ویرایش بارنامه شماره ${row.barno} رد شد. دلیل: ${reason||'ذکر نشده'}`, 'reject', row.id);
  log(u?.username, 'reject_edit', `رد ویرایش بارنامه ${row.barno}`);
  res.json({ success:true });
});

// حذف
app.delete('/api/archives/:id', auth, adminOnly, (req, res) => {
  const row = db.prepare('SELECT barno,rig_id FROM archives WHERE id=?').get(parseInt(req.params.id));
  db.prepare('DELETE FROM archives WHERE id=?').run(parseInt(req.params.id));
  if (row) log(getUser(req.user.id)?.username||'?', 'delete_archive', `حذف بارنامه ${row.barno}`);
  res.json({ success:true });
});

// ===== CATALOG =====
app.get('/api/catalog', auth, (req, res) => {
  const { q } = req.query;
  res.json(q
    ? db.prepare('SELECT * FROM goods_catalog WHERE name LIKE ? ORDER BY name LIMIT 20').all('%'+q+'%')
    : db.prepare('SELECT * FROM goods_catalog ORDER BY name LIMIT 100').all());
});
app.post('/api/catalog', auth, (req, res) => {
  const { name, unit } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'نام کالا الزامی' });
  if (db.prepare('SELECT id FROM goods_catalog WHERE name=?').get(name.trim()))
    return res.status(409).json({ error: 'این کالا قبلاً ثبت شده' });
  const u = getUser(req.user.id);
  const r = db.prepare('INSERT INTO goods_catalog (name,unit,created_by) VALUES (?,?,?)').run(name.trim(), unit?.trim()||'', u?.username||'');
  res.json({ success:true, id:r.lastInsertRowid, name:name.trim(), unit:unit?.trim()||'' });
});
app.delete('/api/catalog/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM goods_catalog WHERE id=?').run(parseInt(req.params.id));
  res.json({ success:true });
});

// ===== LOGS =====
app.get('/api/logs', auth, adminOnly, (req, res) => {
  const { username, limit } = req.query;
  let sql = 'SELECT * FROM activity_logs WHERE 1=1';
  const params = [];
  if (username) { sql += ' AND username LIKE ?'; params.push('%'+username+'%'); }
  sql += ' ORDER BY created_at DESC LIMIT ?';
  params.push(parseInt(limit)||100);
  res.json(db.prepare(sql).all(...params));
});

// ===== NOTIFICATIONS =====
app.get('/api/notifications', auth, (req, res) => {
  const u = getUser(req.user.id);
  res.json(db.prepare('SELECT * FROM notifications WHERE to_user=? ORDER BY created_at DESC LIMIT 50').all(u?.username));
});
app.post('/api/notifications', auth, adminOnly, (req, res) => {
  const { to_user, message } = req.body;
  if (!to_user || !message) return res.status(400).json({ error: 'گیرنده و پیام الزامی' });
  const u = getUser(req.user.id);
  if (to_user === 'ALL') {
    db.prepare('SELECT username FROM users WHERE username!=?').all(u?.username)
      .forEach(t => notify(u?.username, t.username, message));
  } else {
    notify(u?.username, to_user, message);
  }
  res.json({ success:true });
});
app.post('/api/notifications/yard', auth, (req, res) => {
  const { to_yard, message, archive_id, type } = req.body;
  if (!to_yard || !message) return res.status(400).json({ error: 'اطلاعات ناقص' });
  const u = getUser(req.user.id);
  notifyYard(u?.username, to_yard, message, type||'barnameh', archive_id||null);
  res.json({ success:true });
});
app.put('/api/notifications/read-all', auth, (req, res) => {
  const u = getUser(req.user.id);
  db.prepare('UPDATE notifications SET is_read=1 WHERE to_user=?').run(u?.username);
  res.json({ success:true });
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => console.log(`🚀 IMS port ${PORT}`));
