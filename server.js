require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === 'production';
if (production && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
  throw new Error('SESSION_SECRET must be at least 32 characters in production');
}
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : __dirname;
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'voxella.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 email TEXT NOT NULL COLLATE NOCASE UNIQUE, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user', status TEXT NOT NULL DEFAULT 'active',
 created_at TEXT NOT NULL, last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS licenses (
 id INTEGER PRIMARY KEY AUTOINCREMENT, key_hash TEXT NOT NULL UNIQUE,
 key_preview TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'unused',
 assigned_user_id INTEGER REFERENCES users(id), activated_user_id INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL, expires_at TEXT, activated_at TEXT, revoked_at TEXT,
 created_by INTEGER REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS login_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id),
 login TEXT NOT NULL, success INTEGER NOT NULL, ip TEXT, user_agent TEXT, created_at TEXT NOT NULL
);
`);
const now = () => new Date().toISOString();
const hashKey = key => crypto.createHash('sha256').update(key).digest('hex');
const randomKey = () => {
 const raw = crypto.randomBytes(18).toString('hex').toUpperCase();
 return `VOX-${raw.slice(0,6)}-${raw.slice(6,12)}-${raw.slice(12,18)}-${raw.slice(18,24)}`;
};

// Create initial admin only when the database has no admin. Configure credentials in .env before first run.
const adminName = process.env.ADMIN_USERNAME || 'admin';
const adminEmail = process.env.ADMIN_EMAIL || 'admin@example.com';
const adminPass = process.env.ADMIN_PASSWORD || 'ChangeThisAdminPassword_123!';
if (!db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").get()) {
 const existing = db.prepare('SELECT id FROM users WHERE username=? OR email=?').get(adminName, adminEmail);
 if (existing) {
   db.prepare("UPDATE users SET role='admin' WHERE id=?").run(existing.id);
 } else {
   db.prepare('INSERT INTO users(username,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?)')
     .run(adminName, adminEmail, bcrypt.hashSync(adminPass, 12), 'admin', 'active', now());
 }
 console.log(`Initial admin account configured: ${adminName}. Change its password after first login.`);
}

app.set('trust proxy', production ? 1 : false);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(session({
 store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
 name: 'voxella.sid', secret: process.env.SESSION_SECRET || 'dev-only-change-this-session-secret-please',
 resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.COOKIE_SECURE === 'true', maxAge: 1000 * 60 * 60 * 24 * 7 }
}));
app.use(express.static(path.join(__dirname, 'public')));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false });
const clean = v => typeof v === 'string' ? v.trim() : '';
const publicUser = id => db.prepare(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at AS createdAt,
 u.last_login_at AS lastLoginAt,
 (SELECT expires_at FROM licenses l WHERE l.activated_user_id=u.id AND l.status='active' ORDER BY l.id DESC LIMIT 1) AS licenseExpiresAt,
 EXISTS(SELECT 1 FROM licenses l WHERE l.activated_user_id=u.id AND l.status='active' AND (l.expires_at IS NULL OR l.expires_at > ?)) AS licenseActive
 FROM users u WHERE u.id=?`).get(now(), id);
const requireAuth = (req,res,next) => {
 if (!req.session.userId) return res.status(401).json({error:'Требуется авторизация'});
 const user = db.prepare('SELECT id,role,status FROM users WHERE id=?').get(req.session.userId);
 if (!user || user.status !== 'active') { req.session.destroy(()=>{}); return res.status(401).json({error:'Аккаунт недоступен'}); }
 req.user = user; next();
};
const requireAdmin = (req,res,next) => { if(req.user?.role !== 'admin') return res.status(403).json({error:'Недостаточно прав'}); next(); };
function recordLogin(req, login, success, userId=null) {
 db.prepare('INSERT INTO login_events(user_id,login,success,ip,user_agent,created_at) VALUES(?,?,?,?,?,?)')
 .run(userId, login.slice(0,190), success?1:0, req.ip || null, (req.get('user-agent')||'').slice(0,400), now());
}

app.post('/api/auth/register', authLimiter, async (req,res) => {
 const username=clean(req.body.username), email=clean(req.body.email).toLowerCase(), password=String(req.body.password||'');
 if(!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return res.status(400).json({error:'Ник: 3–24 символа, латиница, цифры и _'});
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:'Укажите корректный email'});
 if(password.length<10 || password.length>128) return res.status(400).json({error:'Пароль должен содержать от 10 до 128 символов'});
 try {
  const info=db.prepare('INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)').run(username,email,await bcrypt.hash(password,12),now());
  req.session.userId=Number(info.lastInsertRowid); res.status(201).json({user:publicUser(req.session.userId)});
 } catch(e) { if(String(e.code).startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({error:'Такой ник или email уже зарегистрирован'}); throw e; }
});
app.post('/api/auth/login', authLimiter, async (req,res) => {
 const username=clean(req.body.username), password=String(req.body.password||'');
 const user=db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(username);
 const ok=!!user && user.status==='active' && await bcrypt.compare(password,user.password_hash);
 recordLogin(req,username,ok,user?.id||null);
 if(!ok) return res.status(401).json({error:user?.status==='blocked'?'Аккаунт заблокирован':'Неверный никнейм или пароль'});
 db.prepare('UPDATE users SET last_login_at=? WHERE id=?').run(now(),user.id);
 req.session.regenerate(err=>{ if(err)return res.status(500).json({error:'Не удалось создать сессию'}); req.session.userId=user.id; res.json({user:publicUser(user.id)}); });
});
app.post('/api/auth/logout', (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/auth/me', requireAuth, (req,res)=>res.json({user:publicUser(req.user.id)}));

app.post('/api/licenses/activate', requireAuth, (req,res)=>{
 const key=clean(req.body.key).toUpperCase();
 if(!/^VOX-[A-F0-9]{6}(?:-[A-F0-9]{6}){3}$/.test(key)) return res.status(400).json({error:'Формат ключа неверный'});
 const license=db.prepare('SELECT * FROM licenses WHERE key_hash=?').get(hashKey(key));
 if(!license) return res.status(404).json({error:'Ключ не найден'});
 if(license.status==='revoked') return res.status(400).json({error:'Ключ отозван'});
 if(license.expires_at && license.expires_at <= now()) return res.status(400).json({error:'Срок действия ключа истёк'});
 if(license.status!=='unused') return res.status(400).json({error:'Ключ уже использован'});
 if(license.assigned_user_id && license.assigned_user_id!==req.user.id) return res.status(403).json({error:'Ключ выдан другому пользователю'});
 const tx=db.transaction(()=>db.prepare("UPDATE licenses SET status='active',activated_user_id=?,activated_at=? WHERE id=? AND status='unused'").run(req.user.id,now(),license.id));
 const result=tx(); if(!result.changes) return res.status(409).json({error:'Ключ уже активирован'});
 res.json({ok:true,user:publicUser(req.user.id)});
});

app.get('/api/admin/overview', requireAuth, requireAdmin, (req,res)=>{
 const users=db.prepare(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at AS createdAt,
 EXISTS(SELECT 1 FROM licenses l WHERE l.activated_user_id=u.id AND l.status='active' AND (l.expires_at IS NULL OR l.expires_at>?)) AS licenseActive
 FROM users u ORDER BY u.created_at DESC`).all(now());
 const licenses=db.prepare(`SELECT l.id,l.key_preview AS keyPreview,l.status,u.username FROM licenses l LEFT JOIN users u ON u.id=COALESCE(l.activated_user_id,l.assigned_user_id) ORDER BY l.id DESC LIMIT 100`).all();
 const logins=db.prepare(`SELECT e.login,e.success,e.ip,e.created_at AS createdAt,u.username FROM login_events e LEFT JOIN users u ON u.id=e.user_id ORDER BY e.id DESC LIMIT 100`).all();
 const stats={users:db.prepare('SELECT count(*) n FROM users').get().n,activeLicenses:db.prepare("SELECT count(*) n FROM licenses WHERE status='active' AND (expires_at IS NULL OR expires_at>?)").get(now()).n,logins:db.prepare('SELECT count(*) n FROM login_events').get().n};
 res.json({users,licenses,logins,stats});
});
app.post('/api/admin/users/:id/toggle', requireAuth, requireAdmin, (req,res)=>{
 const id=Number(req.params.id); if(id===req.user.id)return res.status(400).json({error:'Нельзя заблокировать самого себя'});
 const u=db.prepare('SELECT id,status,role FROM users WHERE id=?').get(id); if(!u)return res.status(404).json({error:'Пользователь не найден'});
 if(u.role==='admin')return res.status(400).json({error:'Нельзя менять статус администратора через эту операцию'});
 db.prepare('UPDATE users SET status=? WHERE id=?').run(u.status==='active'?'blocked':'active',id); res.json({ok:true});
});
app.post('/api/admin/licenses', requireAuth, requireAdmin, (req,res)=>{
 const userId=req.body.userId?Number(req.body.userId):null, days=Number(req.body.durationDays);
 if(!Number.isInteger(days)||days<0||days>3650)return res.status(400).json({error:'Некорректный срок лицензии'});
 if(userId&&!db.prepare("SELECT id FROM users WHERE id=? AND status='active'").get(userId))return res.status(404).json({error:'Пользователь не найден или заблокирован'});
 const key=randomKey(), expires=days===0?null:new Date(Date.now()+days*86400000).toISOString();
 const info=db.prepare('INSERT INTO licenses(key_hash,key_preview,status,assigned_user_id,created_at,expires_at,created_by) VALUES(?,?,?,?,?,?,?)')
 .run(hashKey(key),key.slice(0,9)+'…','unused',userId,now(),expires,req.user.id);
 res.status(201).json({id:Number(info.lastInsertRowid),key,expiresAt:expires});
});
app.post('/api/admin/licenses/:id/revoke', requireAuth, requireAdmin, (req,res)=>{
 const result=db.prepare("UPDATE licenses SET status='revoked',revoked_at=? WHERE id=? AND status IN ('unused','active')").run(now(),Number(req.params.id));
 if(!result.changes)return res.status(400).json({error:'Лицензия не найдена или уже отозвана'}); res.json({ok:true});
});


// Назначение роли. Роль admin нельзя выдать через обычную панель — это защищает владельца проекта.
app.post('/api/admin/users/:id/role', requireAuth, requireAdmin, (req,res)=>{
 const id=Number(req.params.id), role=clean(req.body.role);
 const allowed=['user','vip','moderator'];
 if(!Number.isInteger(id)||id<1) return res.status(400).json({error:'Некорректный ID пользователя'});
 if(!allowed.includes(role)) return res.status(400).json({error:'Недопустимая роль'});
 if(id===req.user.id) return res.status(400).json({error:'Нельзя изменить собственную роль'});
 const target=db.prepare('SELECT id,role FROM users WHERE id=?').get(id);
 if(!target) return res.status(404).json({error:'Пользователь не найден'});
 if(target.role==='admin') return res.status(403).json({error:'Нельзя изменить роль администратора'});
 db.prepare('UPDATE users SET role=? WHERE id=?').run(role,id);
 res.json({ok:true});
});

// Прямая выдача подписки без передачи пользователю лицензионного ключа.
app.post('/api/admin/subscriptions', requireAuth, requireAdmin, (req,res)=>{
 const userId=Number(req.body.userId), days=Number(req.body.durationDays);
 if(!Number.isInteger(userId)||userId<1) return res.status(400).json({error:'Выберите пользователя'});
 if(!Number.isInteger(days)||days<0||days>3650) return res.status(400).json({error:'Некорректный срок подписки'});
 const target=db.prepare("SELECT id FROM users WHERE id=? AND status='active'").get(userId);
 if(!target) return res.status(404).json({error:'Пользователь не найден или заблокирован'});
 const expires=days===0?null:new Date(Date.now()+days*86400000).toISOString();
 const info=db.prepare("INSERT INTO licenses(key_hash,key_preview,status,assigned_user_id,activated_user_id,created_at,expires_at,activated_at,created_by) VALUES(?,?,?,?,?,?,?,?,?)")
  .run(hashKey('DIRECT-'+crypto.randomBytes(32).toString('hex')), 'DIRECT • '+userId, 'active', userId, userId, now(), expires, now(), req.user.id);
 res.status(201).json({ok:true,id:Number(info.lastInsertRowid),expiresAt:expires});
});

app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Внутренняя ошибка сервера'});});
app.listen(PORT,()=>console.log(`Voxella running at http://localhost:${PORT}`));
