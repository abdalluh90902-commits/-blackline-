import os, secrets
from datetime import datetime
from decimal import Decimal, InvalidOperation
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
db_url = os.environ.get("DATABASE_URL", "sqlite:///blackline.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
db = SQLAlchemy(app)
CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(12), default="user", nullable=False)
    balance = db.Column(db.Numeric(12,2), default=Decimal("0.00"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class PaymentRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    kind = db.Column(db.String(12), nullable=False) # deposit / withdrawal
    amount = db.Column(db.Numeric(12,2), nullable=False)
    method = db.Column(db.String(30), nullable=False)
    reference = db.Column(db.String(100), default="")
    proof_note = db.Column(db.String(300), default="")
    status = db.Column(db.String(12), default="pending", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime)
    user = db.relationship("User")

class Ledger(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    request_id = db.Column(db.Integer, db.ForeignKey("payment_request.id"))
    kind = db.Column(db.String(20), nullable=False)
    amount = db.Column(db.Numeric(12,2), nullable=False)
    balance_after = db.Column(db.Numeric(12,2), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None

@app.context_processor
def inject_user():
    return {"me": current_user(), "agent_number": os.environ.get("AGENT_NUMBER", "01141699820")}

def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            flash("سجّل الدخول أولاً.")
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        u = current_user()
        if not u or u.role != "admin":
            abort(403)
        return fn(*a, **kw)
    return wrapper

def money(raw):
    try:
        x = Decimal(raw).quantize(Decimal("0.01"))
        if x <= 0 or x > Decimal("1000000"):
            raise InvalidOperation()
        return x
    except Exception:
        raise ValueError("أدخل مبلغًا صحيحًا أكبر من صفر.")

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET","POST"])
@limiter.limit("5 per hour")
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if len(username) < 3 or len(username) > 40 or len(password) < 10:
            flash("اسم المستخدم 3–40 حرفًا وكلمة المرور 10 أحرف على الأقل.")
        elif User.query.filter_by(username=username).first():
            flash("اسم المستخدم مستخدم بالفعل.")
        else:
            u = User(username=username, password_hash=generate_password_hash(password))
            db.session.add(u); db.session.commit()
            session.clear(); session["uid"] = u.id
            return redirect(url_for("dashboard"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET","POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == "POST":
        u = User.query.filter_by(username=request.form.get("username","").strip()).first()
        if u and check_password_hash(u.password_hash, request.form.get("password","")):
            session.clear(); session["uid"] = u.id
            return redirect(url_for("dashboard"))
        flash("بيانات الدخول غير صحيحة.")
    return render_template("auth.html", mode="login")

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    u=current_user()
    requests_list=PaymentRequest.query.filter_by(user_id=u.id).order_by(PaymentRequest.created_at.desc()).limit(20).all()
    ledger=Ledger.query.filter_by(user_id=u.id).order_by(Ledger.created_at.desc()).limit(20).all()
    return render_template("dashboard.html", requests=requests_list, ledger=ledger)

@app.route("/payment/<kind>", methods=["GET","POST"])
@login_required
def payment(kind):
    if kind not in ("deposit","withdrawal"): abort(404)
    if request.method=="POST":
        try: amount=money(request.form.get("amount",""))
        except ValueError as e:
            flash(str(e)); return redirect(url_for("payment",kind=kind))
        method=request.form.get("method","")
        allowed=("Vodafone Cash","Orange Cash","Etisalat Cash")
        if method not in allowed:
            flash("اختر وسيلة صحيحة."); return redirect(url_for("payment",kind=kind))
        u=current_user()
        if kind=="withdrawal" and Decimal(u.balance) < amount:
            flash("الرصيد غير كافٍ."); return redirect(url_for("payment",kind=kind))
        req=PaymentRequest(user_id=u.id,kind=kind,amount=amount,method=method,
            reference=request.form.get("reference","")[:100],
            proof_note=request.form.get("proof_note","")[:300])
        db.session.add(req); db.session.commit()
        flash("تم إرسال الطلب للمراجعة. لن يتغير الرصيد قبل اعتماد الإدارة.")
        return redirect(url_for("dashboard"))
    return render_template("payment.html",kind=kind)

@app.route("/crash")
@login_required
def crash():
    return render_template("crash.html")

@app.route("/admin")
@login_required
@admin_required
def admin():
    pending=PaymentRequest.query.filter_by(status="pending").order_by(PaymentRequest.created_at.asc()).all()
    users=User.query.order_by(User.created_at.desc()).limit(100).all()
    return render_template("admin.html", pending=pending, users=users)

@app.post("/admin/review/<int:req_id>")
@login_required
@admin_required
def review(req_id):
    r=db.session.get(PaymentRequest,req_id)
    if not r or r.status!="pending": abort(404)
    action=request.form.get("action")
    if action not in ("approve","reject"): abort(400)
    u=db.session.get(User,r.user_id)
    if action=="approve":
        if r.kind=="deposit":
            u.balance=Decimal(u.balance)+Decimal(r.amount)
            db.session.add(Ledger(user_id=u.id,request_id=r.id,kind="deposit",amount=r.amount,balance_after=u.balance))
        else:
            if Decimal(u.balance)<Decimal(r.amount):
                flash("تعذر اعتماد السحب: الرصيد لم يعد كافيًا.")
                return redirect(url_for("admin"))
            u.balance=Decimal(u.balance)-Decimal(r.amount)
            db.session.add(Ledger(user_id=u.id,request_id=r.id,kind="withdrawal",amount=-Decimal(r.amount),balance_after=u.balance))
        r.status="approved"
    else:
        r.status="rejected"
    r.reviewed_at=datetime.utcnow()
    db.session.commit()
    flash("تم تحديث الطلب.")
    return redirect(url_for("admin"))

@app.errorhandler(403)
def forbidden(e): return "غير مسموح.",403

with app.app_context():
    db.create_all()
    # Bootstrap admin only when an explicit password hash is configured.
    admin_name=os.environ.get("ADMIN_USERNAME","admin")
    admin_hash=os.environ.get("ADMIN_PASSWORD_HASH","")
    if admin_hash and not User.query.filter_by(username=admin_name).first():
        db.session.add(User(username=admin_name,password_hash=admin_hash,role="admin"))
        db.session.commit()

if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=False)
