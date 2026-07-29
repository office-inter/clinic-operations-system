// auth.js — تسجيل الدخول، التحقق من الهوية عبر توكن JWT محفوظ بكوكي httpOnly، وفرض الصلاحيات فعلياً من الخادم
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('❌ خطأ فادح: متغير البيئة JWT_SECRET غير مضبوط. لن يعمل الخادم بدون قيمة سرية طويلة وعشوائية.');
  process.exit(1);
}
const TOKEN_EXPIRES_IN = '12h';
const isProd = process.env.NODE_ENV === 'production';

function logAudit(username, department, action, target, details, ip) {
  db.prepare(`INSERT INTO audit_log (username, department, action, target, details, ip) VALUES (?,?,?,?,?,?)`)
    .run(username || null, department || null, action, target || null, details ? JSON.stringify(details) : null, ip || null);
}

function issueTokenCookie(res, user) {
  const token = jwt.sign(
    { id: user.id, username: user.username, department: user.department, fullName: user.full_name },
    JWT_SECRET,
    { expiresIn: TOKEN_EXPIRES_IN }
  );
  res.cookie('token', token, {
    httpOnly: true,       // يمنع الوصول للتوكن عبر جافاسكربت بالمتصفح (يحمي من هجمات XSS)
    secure: isProd,        // يفرض HTTPS في بيئة الإنتاج
    sameSite: 'lax',
    maxAge: 12 * 60 * 60 * 1000,
  });
}

async function login(req, res) {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'الرجاء إدخال اسم المستخدم وكلمة المرور' });
  }
  const user = db.prepare('SELECT * FROM employees WHERE username = ?').get(username.trim());
  // رسالة خطأ موحّدة دائماً (لا نكشف هل اسم المستخدم موجود أم لا، لمنع تخمين الحسابات)
  const genericError = () => res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });

  if (!user || !user.active) {
    logAudit(username, null, 'LOGIN_FAILED', null, { reason: 'user_not_found_or_inactive' }, req.ip);
    return genericError();
  }
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    logAudit(username, user.department, 'LOGIN_FAILED', null, { reason: 'bad_password' }, req.ip);
    return genericError();
  }
  const deptSetting = db.prepare('SELECT * FROM dept_settings WHERE department = ?').get(user.department);
  if (deptSetting && !deptSetting.enabled) {
    logAudit(username, user.department, 'LOGIN_BLOCKED', null, { reason: 'department_disabled' }, req.ip);
    return res.status(403).json({ error: 'هذا القسم معطّل حالياً من قبل الإدارة' });
  }

  issueTokenCookie(res, user);
  logAudit(username, user.department, 'LOGIN_SUCCESS', null, null, req.ip);
  res.json({ id: user.id, username: user.username, department: user.department, fullName: user.full_name });
}

function logout(req, res) {
  if (req.user) logAudit(req.user.username, req.user.department, 'LOGOUT', null, null, req.ip);
  res.clearCookie('token');
  res.json({ ok: true });
}

// Middleware: يتحقق من صحة التوكن ويرفض أي طلب بدونه أو بتوكن غير صالح/منتهي
function requireAuth(req, res, next) {
  const token = req.cookies && req.cookies.token;
  if (!token) return res.status(401).json({ error: 'يجب تسجيل الدخول' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    // نتحقق أن المستخدم ما زال نشطاً وقسمه ما زال مفعّلاً (وليس فقط أن التوكن صالح شكلياً)
    const user = db.prepare('SELECT * FROM employees WHERE id = ?').get(payload.id);
    if (!user || !user.active) return res.status(401).json({ error: 'الحساب غير موجود أو معطّل' });
    const deptSetting = db.prepare('SELECT * FROM dept_settings WHERE department = ?').get(user.department);
    if (deptSetting && !deptSetting.enabled && user.department !== 'admin') {
      return res.status(403).json({ error: 'هذا القسم معطّل حالياً من قبل الإدارة' });
    }
    req.user = { id: user.id, username: user.username, department: user.department, fullName: user.full_name };
    next();
  } catch (e) {
    return res.status(401).json({ error: 'جلسة الدخول منتهية، الرجاء تسجيل الدخول مجدداً' });
  }
}

// Middleware: يفرض أن يكون المستخدم من قسم الإدارة فقط
function requireAdmin(req, res, next) {
  if (req.user.department !== 'admin') {
    logAudit(req.user.username, req.user.department, 'FORBIDDEN', req.originalUrl, null, req.ip);
    return res.status(403).json({ error: 'هذا الإجراء متاح للإدارة فقط' });
  }
  next();
}

// Middleware: يفرض أن يكون المستخدم من قسم محدد (أو من الإدارة، التي تملك صلاحية كاملة دائماً)
function requireDept(...depts) {
  return (req, res, next) => {
    if (req.user.department === 'admin') return next();
    if (!depts.includes(req.user.department)) {
      logAudit(req.user.username, req.user.department, 'FORBIDDEN', req.originalUrl, null, req.ip);
      return res.status(403).json({ error: 'ليس لديك صلاحية الوصول لهذا الإجراء' });
    }
    next();
  };
}

// Middleware: يتحقق فعلياً (من قاعدة البيانات على الخادم) من صلاحية تعديل/حذف/إلغاء
// هذا هو الفرق الجوهري عن النسخة السابقة: لا يمكن تجاوزه من المتصفح لأنه يُفحص هنا فقط
function requirePermission(action) {
  const column = { edit: 'can_edit', delete: 'can_delete', cancel: 'can_cancel' }[action];
  return (req, res, next) => {
    if (req.user.department === 'admin') return next(); // الإدارة دائماً لديها كل الصلاحيات
    const s = db.prepare('SELECT * FROM dept_settings WHERE department = ?').get(req.user.department);
    if (!s || !s[column]) {
      logAudit(req.user.username, req.user.department, 'FORBIDDEN_PERMISSION', req.originalUrl, { action }, req.ip);
      return res.status(403).json({ error: 'ليس لديك صلاحية القيام بهذا الإجراء. تواصل مع الإدارة.' });
    }
    next();
  };
}

module.exports = { login, logout, requireAuth, requireAdmin, requireDept, requirePermission, logAudit };
