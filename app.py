import os
import secrets
import math
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, session, abort, send_file, jsonify, make_response
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError

app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY مش متظبط في EthioDeploy - لازم تثبته ومش يتغير")
app.config["SECRET_KEY"] = SECRET_KEY

db_url = os.environ.get("DATABASE_URL", "sqlite:///blackline.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=365)
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=365)

UPLOAD_FOLDER = os.environ.get("PRIVATE_UPLOAD_FOLDER", os.path.join(app.instance_path, "private_uploads"))
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

db = SQLAlchemy(app)
CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["10000 per day", "1000 per hour"])

MIN_DEPOSIT = Decimal("300.00")
MAX_WITHDRAWAL = Decimal("50000.00")
ALLOWED_METHODS = ("Vodafone Cash", "Orange Cash", "Etisalat Cash")
ALLOWED_IMAGES = {"jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff", "png": b"\x89PNG\r\n\x1a\n", "webp": b"RIFF"}

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(12), default="user", nullable=False)
    balance = db.Column(db.Numeric(12, 2), default=Decimal("0.00"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class PaymentRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    kind = db.Column(db.String(12), nullable=False)
    amount = db.Column(db.Numeric(12, 2), nullable=False)
    method = db.Column(db.String(30), nullable=False)
    reference = db.Column(db.String(100), default="")
    proof_note = db.Column(db.String(300), default="")
    status = db.Column(db.String(12), default="pending", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime)
    user = db.relationship("User")

class PaymentProof(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    request_id = db.Column(db.Integer, db.ForeignKey("payment_request.id"), unique=True, nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Ledger(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    request_id = db.Column(db.Integer, db.ForeignKey("payment_request.id"))
    kind = db.Column(db.String(30), nullable=False)
    amount = db.Column(db.Numeric(12, 2), nullable=False)
    balance_after = db.Column(db.Numeric(12, 2), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class CrashRound(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    round_no = db.Column(db.Integer, unique=True, nullable=False)
    crash_at = db.Column(db.Numeric(6, 2), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None

@app.context_processor
def inject_user():
    return {"me": current_user(), "agent_number": os.environ.get("AGENT_NUMBER", "01141699820")}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            if request.path.startswith("/api/"):
                return jsonify({"error": "unauthorized", "login_required": True}), 401
            flash("سجّل الدخول أولاً.")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user.role != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

def money(raw):
    try:
        value = Decimal(raw).quantize(Decimal("0.01"))
        if not value.is_finite() or value <= 0 or value > Decimal("1000000"):
            raise InvalidOperation()
        return value
    except Exception:
        raise ValueError("أدخل مبلغًا صحيحًا.")

def validate_image(file):
    if not file or not file.filename:
        raise ValueError("ارفع صورة إيصال التحويل.")
    extension = file.filename.rsplit(".", 1)[-1].lower()
    if extension not in ALLOWED_IMAGES:
        raise ValueError("صيغة الصورة غير مدعومة.")
    signature = ALLOWED_IMAGES[extension]
    header = file.stream.read(16)
    file.stream.seek(0)
    if not header.startswith(signature):
        raise ValueError("ملف الصورة غير صالح.")
    if extension == "webp" and header[8:12] != b"WEBP":
        raise ValueError("ملف الصورة غير صالح.")
    return extension

def save_one_click_cookie(resp, username, password):
    resp.set_cookie("bl_user", username, max_age=30*24*3600, httponly=False, samesite="Lax")
    resp.set_cookie("bl_pass", password, max_age=30*24*3600, httponly=False, samesite="Lax")
    return resp

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("1000 per hour")
def register():
    if request.method == "POST":
        method = request.form.get("method", "")
        one_click_pass = None
        if method == "one_click":
            username = "user" + secrets.token_hex(4)
            password = secrets.token_hex(5)
            one_click_pass = password
        elif request.form.get("phone"):
            username = request.form.get("phone", "").strip()
            password = request.form.get("password", "")
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
        if "@" in username:
            username = username.split("@")[0]
        if method == "one_click":
            pass
        elif len(username) < 3 or len(username) > 40 or len(password) < 10:
            flash("اسم المستخدم 3–40 حرفًا وكلمة المرور 10 أحرف على الأقل.")
            return render_template("auth.html", mode="register")
        elif User.query.filter_by(username=username).first():
            flash("اسم المستخدم مستخدم بالفعل.")
            return render_template("auth.html", mode="register")
        user = User(username=username, password_hash=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        session.clear()
        session["uid"] = user.id
        session.permanent = True
        if method != "one_click" and request.form.get("remember") != "on":
            session.permanent = False
        if one_click_pass:
            flash(f"حسابك اتعمل! اسمك: {username} | كلمة السر: {one_click_pass} - احفظهم")
            resp = make_response(redirect(url_for("home")))
            save_one_click_cookie(resp, username, one_click_pass)
            return resp
        return redirect(url_for("home"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("1000 per hour")
def login():
    if request.method == "POST":
        _login = request.form.get("username", "").strip() or request.form.get("phone", "").strip()
        if "@" in _login:
            _login = _login.split("@")[0]
        user = User.query.filter_by(username=_login).first()
        if user and check_password_hash(user.password_hash, request.form.get("password", "")):
            session.clear()
            session["uid"] = user.id
            session.permanent = True
            if request.form.get("remember") != "on":
                session.permanent = False
            resp = make_response(redirect(url_for("home")))
            if request.form.get("remember") == "on":
                save_one_click_cookie(resp, _login, request.form.get("password", ""))
            return resp
        flash("بيانات الدخول غير صحيحة.")
    return render_template("auth.html", mode="login")

@app.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    session.clear()
    resp = make_response(redirect(url_for("login", logged_out=1)))
    return resp

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    requests_list = PaymentRequest.query.filter_by(user_id=user.id).order_by(PaymentRequest.created_at.desc()).limit(20).all()
    ledger = Ledger.query.filter_by(user_id=user.id).order_by(Ledger.created_at.desc()).limit(20).all()
    return render_template("dashboard.html", requests=requests_list, ledger=ledger)

@app.route("/payment/<kind>", methods=["GET", "POST"])
@login_required
def payment(kind):
    if kind not in ("deposit", "withdrawal"):
        abort(404)
    if request.method == "POST":
        try:
            amount = money(request.form.get("amount", ""))
        except ValueError as error:
            flash(str(error))
            return redirect(url_for("payment", kind=kind))
        method = request.form.get("method", "")
        if method not in ALLOWED_METHODS:
            flash("اختر وسيلة صحيحة.")
            return redirect(url_for("payment", kind=kind))
        user = current_user()
        if kind == "deposit":
            if amount < MIN_DEPOSIT:
                flash("الحد الأدنى للإيداع 300 جنيه.")
                return redirect(url_for("payment", kind=kind))
            image = request.files.get("receipt")
            try:
                extension = validate_image(image)
            except ValueError as error:
                flash(str(error))
                return redirect(url_for("payment", kind=kind))
            filename = secrets.token_hex(24) + "." + extension
            image.save(os.path.join(UPLOAD_FOLDER, filename))
            payment_request = PaymentRequest(user_id=user.id, kind="deposit", amount=amount, method=method, reference=request.form.get("reference", "")[:100], proof_note=request.form.get("proof_note", "")[:300])
            db.session.add(payment_request)
            db.session.flush()
            db.session.add(PaymentProof(request_id=payment_request.id, filename=filename))
            db.session.commit()
            flash("تم تسجيل طلب الإيداع للمراجعة.")
        else:
            if amount > MAX_WITHDRAWAL:
                flash("الحد الأقصى للسحب 50,000 جنيه.")
                return redirect(url_for("payment", kind=kind))
            try:
                user = User.query.filter_by(id=user.id).with_for_update().one()
                if Decimal(user.balance) < amount:
                    db.session.rollback()
                    flash("الرصيد المتاح غير كافٍ.")
                    return redirect(url_for("payment", kind=kind))
                user.balance = Decimal(user.balance) - amount
                payment_request = PaymentRequest(user_id=user.id, kind="withdrawal", amount=amount, method=method, reference=request.form.get("reference", "")[:100], proof_note=request.form.get("proof_note", "")[:300])
                db.session.add(payment_request)
                db.session.flush()
                db.session.add(Ledger(user_id=user.id, request_id=payment_request.id, kind="withdrawal_hold", amount=-amount, balance_after=user.balance))
                db.session.commit()
                flash("تم تسجيل طلب السحب.")
            except Exception:
                db.session.rollback()
                raise
        return redirect(url_for("dashboard"))
    return render_template("payment.html", kind=kind)

@app.route("/deposit")
@login_required
def deposit():
    return redirect(url_for("payment", kind="deposit"))

@app.route("/withdraw")
@login_required
def withdraw():
    return redirect(url_for("payment", kind="withdrawal"))

@app.route("/settings")
@login_required
def settings():
    return redirect(url_for("dashboard"))

@app.route("/menu")
def menu():
    return redirect(url_for("home"))

@app.route("/notifications")
@login_required
def notifications():
    return redirect(url_for("dashboard"))

@app.route("/api/wallet")
def api_wallet():
    u = current_user()
    if not u:
        return jsonify({"balance": 0})
    return jsonify({"balance": float(u.balance), "username": u.username})

@app.route("/api/balance")
def api_balance():
    return api_wallet()

@app.route("/api/me")
def api_me():
    u = current_user()
    if not u:
        return jsonify({"balance": 0}), 200
    return jsonify({"balance": float(u.balance), "username": u.username, "user": {"balance": float(u.balance)}})

@app.route("/api/user")
def api_user():
    return api_me()

@app.route("/admin")
@login_required
@admin_required
def admin():
    pending = PaymentRequest.query.filter_by(status="pending").order_by(PaymentRequest.created_at.asc()).all()
    users = User.query.order_by(User.created_at.desc()).limit(100).all()
    return render_template("admin.html", pending=pending, users=users)

@app.route("/admin/proof/<int:req_id>")
@login_required
@admin_required
def admin_proof(req_id):
    proof = PaymentProof.query.filter_by(request_id=req_id).first_or_404()
    filepath = os.path.join(UPLOAD_FOLDER, proof.filename)
    if not os.path.isfile(filepath):
        abort(404)
    return send_file(filepath, as_attachment=False)

@app.post("/admin/review/<int:req_id>")
@login_required
@admin_required
def review(req_id):
    try:
        payment_request = PaymentRequest.query.filter_by(id=req_id, status="pending").with_for_update().one_or_none()
        if not payment_request:
            abort(404)
        action = request.form.get("action")
        if action not in ("approve", "reject"):
            abort(400)
        user = User.query.filter_by(id=payment_request.user_id).with_for_update().one()
        if action == "approve":
            if payment_request.kind == "deposit":
                proof = PaymentProof.query.filter_by(request_id=payment_request.id).first()
                if not proof:
                    flash("لا يوجد إيصال مرفق.")
                    return redirect(url_for("admin"))
                user.balance = Decimal(user.balance) + Decimal(payment_request.amount)
                db.session.add(Ledger(user_id=user.id, request_id=payment_request.id, kind="deposit", amount=payment_request.amount, balance_after=user.balance))
            payment_request.status = "approved"
        else:
            if payment_request.kind == "withdrawal":
                user.balance = Decimal(user.balance) + Decimal(payment_request.amount)
                db.session.add(Ledger(user_id=user.id, request_id=payment_request.id, kind="withdrawal_refund", amount=payment_request.amount, balance_after=user.balance))
            payment_request.status = "rejected"
        payment_request.reviewed_at = datetime.utcnow()
        db.session.commit()
        flash("تم تحديث الطلب.")
    except Exception:
        db.session.rollback()
        raise
    return redirect(url_for("admin"))

def get_current_round():
    now = datetime.utcnow()
    round_row = CrashRound.query.order_by(CrashRound.round_no.desc()).first()
    if round_row is None:
        new_round = CrashRound(round_no=1, crash_at=Decimal(str(round(secrets.SystemRandom().uniform(1.15, 5.00), 2))))
        db.session.add(new_round)
        try:
            db.session.commit()
            round_row = new_round
        except IntegrityError:
            db.session.rollback()
            round_row = CrashRound.query.order_by(CrashRound.round_no.desc()).first()
    duration = max(1.0, math.log(float(round_row.crash_at)) / 0.16)
    total_life = 10.0 + duration + 5.0
    age = max(0.0, (now - round_row.created_at).total_seconds())
    if age >= total_life:
        new_round = CrashRound(round_no=round_row.round_no + 1, crash_at=Decimal(str(round(secrets.SystemRandom().uniform(1.15, 5.00), 2))))
        db.session.add(new_round)
        try:
            db.session.commit()
            round_row = new_round
        except IntegrityError:
            db.session.rollback()
            round_row = CrashRound.query.order_by(CrashRound.round_no.desc()).first()
        now = datetime.utcnow()
    duration = max(1.0, math.log(float(round_row.crash_at)) / 0.16)
    age = max(0.0, (now - round_row.created_at).total_seconds())
    return round_row, age, duration

@app.route("/api/crash/state")
@login_required
@limiter.exempt
def crash_state():
    round_row, age, duration = get_current_round()
    countdown = max(0, 10 - int(age)) if age < 10 else 0
    elapsed = max(0.0, age - 10)
    crashed = age >= 10 + duration
    multiplier = min(float(round_row.crash_at), math.exp(elapsed * 0.16)) if age >= 10 else 1.0
    return jsonify({"round": round_row.round_no, "phase": ("countdown" if age < 10 else ("crashed" if crashed else "live")), "countdown": countdown, "multiplier": round(multiplier, 2), "crash_at": float(round_row.crash_at), "age": round(age, 2)})

@app.route("/crash")
@login_required
def crash():
    return render_template("crash.html")

@app.errorhandler(403)
def forbidden(error):
    return "غير مسموح.", 403

with app.app_context():
    db.create_all()
    admin_name = os.environ.get("ADMIN_USERNAME", "admin")
    admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", "")
    if admin_hash and not User.query.filter_by(username=admin_name).first():
        db.session.add(User(username=admin_name, password_hash=admin_hash, role="admin"))
        db.session.commit()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
# ===== بنقرة واحدة - التسجيل السريع =====
import random, string, hashlib, sqlite3
from flask import request, jsonify, session

@app.route('/api/register-one-click', methods=['POST'])
def api_register_one_click():
    data = request.get_json() or {}
    currency = data.get('currency','EGP')
    promo = (data.get('promo') or '').strip().upper()

    valid = {'WELCOME100':100, 'BLACKLINE':50}
    bonus = 0
    if promo:
        if promo in valid:
            bonus = valid[promo]
        else:
            return jsonify({'success':False,'message':'البروموكود غلط'}), 400

    username = 'user_' + ''.join(random.choices(string.digits, k=8))
    password = ''.join(random.choices(string.ascii_letters + string.digits, k=8))
    ph = hashlib.sha256(password.encode()).hexdigest()

    con = sqlite3.connect('blackline.db')
    con.execute('''CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, country TEXT, currency TEXT, promo TEXT, balance REAL DEFAULT 0)''')
    con.execute('INSERT INTO users (username,password,country,currency,promo,balance) VALUES (?,?,?,?,?,?)',(username,ph,'مصر',currency,promo,bonus))
    con.commit()
    uid = con.execute('SELECT id FROM users WHERE username=?',(username,)).fetchone()[0]
    con.close()

    session['user_id'] = uid
    session['username'] = username
    return jsonify({'success':True,'username':username,'password':password})
@app.route('/register')
def register_page():
    return render_template('register.html')
@app.before_request
def force_register():
    if request.path == '/register':
        return render_template('register.html')
