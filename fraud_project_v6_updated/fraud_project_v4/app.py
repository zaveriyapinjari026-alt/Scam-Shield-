from flask import Flask, request, jsonify, render_template, session, redirect, url_for, make_response
from werkzeug.security import generate_password_hash, check_password_hash
import pymysql
import pymysql.cursors
import re
from datetime import datetime
from functools import wraps
import csv
import io
import os
import requests as http_requests

app = Flask(__name__)
app.secret_key = "ScamShield_India_Secret_2025_XK9#Secure@Production"

# ── DB CONFIG ── Change your MySQL password here ───────────────────────────────
DB_CONFIG = {
    "host":     "localhost",
    "user":     "root",
    "password": "",   # <── Change this to your MySQL password
    "database": "scamshield_india"
}

# ── Admin Credentials (change before deploying) ────────────────────────────────
ADMIN_USERNAME     = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash("Admin@1234")

# ── Scam keywords for text analysis ───────────────────────────────────────────
SCAM_KEYWORDS = [
    "kyc", "otp", "verify", "urgent", "prize", "won", "lottery", "click here",
    "free money", "investment", "double money", "aadhaar", "pan card", "bank account",
    "password", "pin", "cvv", "job offer", "work from home", "google pay",
    "paytm", "amazon", "courier", "emi", "loan approved", "congratulations",
    "selected", "gift", "reward", "claim now", "limited time", "account blocked",
    "immediate action", "verify account", "security alert", "activate now",
    "dear customer", "suspicious activity", "update your", "refund pending"
]

# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def get_db():
    return pymysql.connect(
        host=DB_CONFIG["host"],
        user=DB_CONFIG["user"],
        password=DB_CONFIG["password"],
        database=DB_CONFIG["database"],
        charset='utf8mb4'
    )

def user_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("user_login"))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated

# ══════════════════════════════════════════════════════════════════════════════
# SCAM ANALYSIS ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def analyse_text(text):
    text_lower = text.lower()
    found = [kw for kw in SCAM_KEYWORDS if kw in text_lower]
    risk  = min(100, len(found) * 15)
    level = "HIGH" if risk >= 60 else ("MEDIUM" if risk >= 30 else "LOW")
    return risk, level, found

def check_phone(phone):
    phone = re.sub(r'\D', '', phone)
    risk, flags, status = 0, [], "UNVERIFIED"
    try:
        db  = get_db()
        cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT * FROM reported_numbers WHERE phone_number=%s", (phone,))
        row = cur.fetchone()
        cur.close(); db.close()
        if row:
            status = row['status']
            if status == "CONFIRMED_FRAUD":
                risk = 95
                flags.append("CONFIRMED FRAUD — Verified by admin")
                flags.append(f"Total reports: {row['report_count']} from {row['unique_reporters']} unique users")
            elif status == "SAFE":
                risk = 5
                flags.append("Marked SAFE by admin — this number is verified safe")
            else:
                c, u = row['report_count'], row['unique_reporters']
                if u >= 5:
                    risk = min(100, 55 + c * 3)
                    flags.append(f"{u} users reported this number — HIGH RISK")
                elif u >= 3:
                    risk = min(85, 40 + c * 5)
                    flags.append(f"{u} different users reported this number — suspicious")
                elif u == 2:
                    risk = 35; flags.append("2 users reported — please verify before trusting")
                elif u == 1:
                    risk = 20; flags.append("1 user reported — unverified, proceed with caution")
                if c > 1:
                    flags.append(f"Total report count: {c}")
    except Exception:
        pass
    level = "HIGH" if risk >= 60 else ("MEDIUM" if risk >= 30 else "LOW")
    return risk, level, flags

def check_url(url):
    risk, flags = 0, []
    suspicious_tlds   = [".xyz",".tk",".ml",".cf",".ga",".gq",".click",".link",".top",".pw",".info"]
    suspicious_words  = ["login","verify","secure","update","account","bank","paypal",
                         "amazon","flipkart","netflix","free","win","lucky","prize","reward",
                         "confirm","wallet","activate","suspended"]
    for tld in suspicious_tlds:
        if tld in url.lower():
            risk += 30; flags.append(f"Suspicious domain extension: {tld}")
    for word in suspicious_words:
        if word in url.lower():
            risk += 10; flags.append(f"Suspicious keyword in URL: '{word}'")
    if not url.startswith("https"):
        risk += 20; flags.append("Not HTTPS — insecure connection, data may be at risk")
    risk = min(100, risk)
    level = "HIGH" if risk >= 60 else ("MEDIUM" if risk >= 30 else "LOW")
    return risk, level, flags

# ══════════════════════════════════════════════════════════════════════════════
# LANDING PAGE
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def landing():
    return render_template("landing.html")

# ══════════════════════════════════════════════════════════════════════════════
# USER AUTH
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/register", methods=["GET","POST"])
def user_register():
    if session.get("user_id"):
        return redirect(url_for("user_dashboard"))
    error = None
    if request.method == "POST":
        full_name        = request.form.get("full_name","").strip()
        email            = request.form.get("email","").strip().lower()
        password         = request.form.get("password","")
        confirm_password = request.form.get("confirm_password","")
        phone            = request.form.get("phone","").strip()
        if not all([full_name, email, password, confirm_password]):
            error = "All required fields must be filled."
        elif len(full_name) < 2:
            error = "Full name must be at least 2 characters."
        elif not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
            error = "Please enter a valid email address."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            try:
                db  = get_db(); cur = db.cursor()
                cur.execute("SELECT id FROM users WHERE email=%s", (email,))
                if cur.fetchone():
                    error = "Email already registered. Please login instead."
                else:
                    pw_hash = generate_password_hash(password)
                    cur.execute(
                        "INSERT INTO users (full_name, email, password_hash, phone) VALUES (%s,%s,%s,%s)",
                        (full_name, email, pw_hash, phone)
                    )
                    db.commit()
                    uid = cur.lastrowid
                    cur.close(); db.close()
                    session["user_id"]    = uid
                    session["user_name"]  = full_name
                    session["user_email"] = email
                    return redirect(url_for("user_dashboard"))
                cur.close(); db.close()
            except Exception as e:
                error = f"Registration failed: {str(e)}"
    return render_template("user_register.html", error=error)

@app.route("/login", methods=["GET","POST"])
def user_login():
    if session.get("user_id"):
        return redirect(url_for("user_dashboard"))
    error = None
    if request.method == "POST":
        email    = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        if not email or not password:
            error = "Email and password are required."
        else:
            try:
                db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
                cur.execute("SELECT * FROM users WHERE email=%s AND is_active=1", (email,))
                user = cur.fetchone()
                cur.close(); db.close()
                if user and check_password_hash(user["password_hash"], password):
                    session["user_id"]    = user["id"]
                    session["user_name"]  = user["full_name"]
                    session["user_email"] = user["email"]
                    return redirect(url_for("user_dashboard"))
                else:
                    error = "Invalid email or password."
            except Exception as e:
                error = f"Login failed: {str(e)}"
    return render_template("user_login.html", error=error)

@app.route("/logout")
def user_logout():
    session.pop("user_id",    None)
    session.pop("user_name",  None)
    session.pop("user_email", None)
    return redirect(url_for("landing"))

@app.route("/dashboard")
@user_required
def user_dashboard():
    return render_template("user_dashboard.html",
                           user_name=session.get("user_name"),
                           user_email=session.get("user_email"),
                           user_id=session.get("user_id"))

# ══════════════════════════════════════════════════════════════════════════════
# USER API
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/check", methods=["POST"])
@user_required
def api_check():
    data  = request.json or {}
    query = data.get("query","").strip()
    if not query:
        return jsonify({"error": "Empty input"}), 400

    if re.match(r'^[\d\s\-\+\(\)]{7,15}$', query):
        risk, level, flags = check_phone(re.sub(r'\D','',query)); kind = "Phone Number"
    elif re.match(r'https?://', query) or ('.' in query.split()[0] and len(query.split()) <= 2):
        risk, level, flags = check_url(query); kind = "URL / Website"
    else:
        risk, level, flags = analyse_text(query); kind = "Message / Text"

    result_summary = f"{level} risk — {len(flags)} flag(s) detected"
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute(
            """INSERT INTO check_logs
               (user_id, user_name, user_email, query, query_type, risk_score, risk_level, result_summary, checked_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (session["user_id"], session["user_name"], session["user_email"],
             query[:500], kind, risk, level, result_summary, datetime.now())
        )
        db.commit(); cur.close(); db.close()
    except Exception:
        pass

    return jsonify({"type": kind, "risk": risk, "level": level, "flags": flags})

@app.route("/api/report", methods=["POST"])
@user_required
def api_report():
    data        = request.json or {}
    phone       = re.sub(r'\D', '', data.get("phone","").strip())
    reason      = data.get("reason","Other").strip()
    description = data.get("description","").strip()
    reporter_ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    if not phone or len(phone) < 7:
        return jsonify({"error": "Valid phone number required (min 7 digits)"}), 400
    if not reason:
        return jsonify({"error": "Please select a reason"}), 400

    uid        = session["user_id"]
    user_name  = session["user_name"]
    user_email = session["user_email"]

    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT id FROM fraud_reports WHERE reported_number=%s AND user_id=%s", (phone, uid))
        if cur.fetchone():
            cur.close(); db.close()
            return jsonify({"error": "You have already reported this number."}), 429

        cur.close()  # close duplicate-check cursor before opening new one
        cur2 = db.cursor()
        cur2.execute(
            """INSERT INTO fraud_reports
               (reported_number, reason, description, user_id, user_name, user_email, reporter_ip, reported_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (phone, reason, description, uid, user_name, user_email, reporter_ip, datetime.now())
        )
        cur2.execute(
            """INSERT INTO reported_numbers (phone_number, report_count, unique_reporters, last_reported)
               VALUES (%s,1,1,%s)
               ON DUPLICATE KEY UPDATE
               report_count=report_count+1, unique_reporters=unique_reporters+1, last_reported=%s""",
            (phone, datetime.now(), datetime.now())
        )
        cur2.execute(
            "UPDATE reported_numbers SET risk_score=LEAST(100,20+unique_reporters*15) WHERE phone_number=%s",
            (phone,)
        )
        db.commit(); cur2.close(); db.close()
        return jsonify({"success": True, "message": "Fraud report submitted successfully! Thank you for keeping India safe."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/my-reports")
@user_required
def api_my_reports():
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT * FROM fraud_reports WHERE user_id=%s ORDER BY reported_at DESC", (session["user_id"],))
        rows = cur.fetchall()
        for r in rows:
            if r.get("reported_at"):
                r["reported_at"] = str(r["reported_at"])
        cur.close(); db.close()
        return jsonify({"reports": rows})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/my-check-history")
@user_required
def api_my_check_history():
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT * FROM check_logs WHERE user_id=%s ORDER BY checked_at DESC LIMIT 50", (session["user_id"],))
        rows = cur.fetchall()
        for r in rows:
            if r.get("checked_at"):
                r["checked_at"] = str(r["checked_at"])
        cur.close(); db.close()
        return jsonify({"logs": rows})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/user-stats")
@user_required
def api_user_stats():
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute("SELECT COUNT(*) FROM fraud_reports WHERE user_id=%s", (session["user_id"],))
        total_reports = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM check_logs WHERE user_id=%s", (session["user_id"],))
        total_checks = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM fraud_reports WHERE user_id=%s AND status='CONFIRMED_FRAUD'", (session["user_id"],))
        confirmed = cur.fetchone()[0]
        cur.close(); db.close()
        return jsonify({"total_reports": total_reports, "total_checks": total_checks, "confirmed": confirmed})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/trending")
@user_required
def api_trending():
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("""
            SELECT phone_number, report_count, unique_reporters, risk_score, status, last_reported
            FROM reported_numbers
            WHERE status != 'SAFE'
            ORDER BY report_count DESC, unique_reporters DESC
            LIMIT 5
        """)
        rows = cur.fetchall()
        for r in rows:
            if r.get("last_reported"):
                r["last_reported"] = str(r["last_reported"])
        cur.close(); db.close()
        return jsonify({"trending": rows})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/dispute", methods=["POST"])
@user_required
def api_dispute():
    data      = request.json or {}
    report_id = data.get("report_id")
    reason    = data.get("reason", "").strip()
    if not report_id:
        return jsonify({"error": "Report ID is required"}), 400
    if not reason or len(reason) < 10:
        return jsonify({"error": "Please provide a reason (min 10 characters)"}), 400
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute(
            "SELECT id FROM fraud_reports WHERE id=%s AND user_id=%s",
            (report_id, session["user_id"])
        )
        row = cur.fetchone()
        cur.close()
        if not row:
            db.close()
            return jsonify({"error": "Report not found or you are not authorized to dispute it"}), 404
        cur2 = db.cursor()
        cur2.execute(
            "UPDATE fraud_reports SET status='REJECTED', description=CONCAT(IFNULL(description,''), ' [DISPUTED: ', %s, ']') WHERE id=%s",
            (reason, report_id)
        )
        db.commit(); cur2.close(); db.close()
        return jsonify({"success": True, "message": "Dispute submitted. Admin will review it shortly."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC STATS (no auth required — used by landing page)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/public-stats")
def public_stats():
    """Returns live counts for the landing page stats bar (no login needed)."""
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute("SELECT COUNT(*) FROM check_logs")
        total_checks = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM fraud_reports")
        total_reports = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM reported_numbers WHERE status='CONFIRMED_FRAUD'")
        confirmed_fraud = cur.fetchone()[0]
        cur.close(); db.close()
        return jsonify({
            "total_checks":    total_checks,
            "total_reports":   total_reports,
            "confirmed_fraud": confirmed_fraud,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ══════════════════════════════════════════════════════════════════════════════
# ADMIN AUTH
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/admin")
def admin_home():
    if session.get("admin_logged_in"):
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_login"))

@app.route("/admin/login", methods=["GET","POST"])
def admin_login():
    if session.get("admin_logged_in"):
        return redirect(url_for("admin_dashboard"))
    error = None
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session["admin_logged_in"] = True
            session["admin_username"]  = username
            return redirect(url_for("admin_dashboard"))
        else:
            error = "Invalid username or password."
    return render_template("admin_login.html", error=error)

@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_logged_in", None)
    session.pop("admin_username",  None)
    return redirect(url_for("admin_login"))

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    return render_template("admin_dashboard.html", admin=session.get("admin_username"))

# ══════════════════════════════════════════════════════════════════════════════
# ADMIN API
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/admin/api/stats")
@admin_required
def admin_stats():
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute("SELECT COUNT(*) FROM users WHERE is_active=1");             total_users     = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM fraud_reports");                        total_reports   = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM fraud_reports WHERE DATE(reported_at)=CURDATE()"); today_reports = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM check_logs");                           total_checks    = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM check_logs WHERE DATE(checked_at)=CURDATE()"); today_checks = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM reported_numbers WHERE status='CONFIRMED_FRAUD'"); confirmed_fraud = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM fraud_reports WHERE status='PENDING'"); pending_reports = cur.fetchone()[0]

        # Daily reports last 7 days
        cur.execute("""SELECT DATE(reported_at) as d, COUNT(*) as c
                       FROM fraud_reports
                       WHERE reported_at >= DATE_SUB(CURDATE(), INTERVAL 6 DAY)
                       GROUP BY DATE(reported_at) ORDER BY d""")
        report_chart = cur.fetchall()

        # Scam types breakdown
        cur.execute("SELECT reason, COUNT(*) as c FROM fraud_reports GROUP BY reason ORDER BY c DESC LIMIT 6")
        type_chart = cur.fetchall()

        cur.close(); db.close()
        return jsonify({
            "total_users":     total_users,
            "total_reports":   total_reports,
            "today_reports":   today_reports,
            "total_checks":    total_checks,
            "today_checks":    today_checks,
            "confirmed_fraud": confirmed_fraud,
            "pending_reports": pending_reports,
            "report_chart_labels": [str(r[0]) for r in report_chart],
            "report_chart_data":   [r[1] for r in report_chart],
            "type_labels":         [r[0] for r in type_chart],
            "type_data":           [r[1] for r in type_chart],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/users")
@admin_required
def admin_users():
    try:
        page   = int(request.args.get("page",1))
        limit  = 20; offset = (page-1)*limit
        search = request.args.get("q","").strip()
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        if search:
            cur.execute(
                """SELECT u.id, u.full_name, u.email, u.phone, u.created_at, u.is_active,
                   (SELECT COUNT(*) FROM fraud_reports WHERE user_id=u.id) as report_count,
                   (SELECT COUNT(*) FROM check_logs WHERE user_id=u.id) as check_count
                   FROM users u WHERE u.full_name LIKE %s OR u.email LIKE %s OR u.phone LIKE %s
                   ORDER BY u.created_at DESC LIMIT %s OFFSET %s""",
                (f"%{search}%",f"%{search}%",f"%{search}%", limit, offset)
            )
        else:
            cur.execute(
                """SELECT u.id, u.full_name, u.email, u.phone, u.created_at, u.is_active,
                   (SELECT COUNT(*) FROM fraud_reports WHERE user_id=u.id) as report_count,
                   (SELECT COUNT(*) FROM check_logs WHERE user_id=u.id) as check_count
                   FROM users u ORDER BY u.created_at DESC LIMIT %s OFFSET %s""",
                (limit, offset)
            )
        rows = cur.fetchall()
        for r in rows:
            if r.get("created_at"): r["created_at"] = str(r["created_at"])
        cur.execute(
            "SELECT COUNT(*) as cnt FROM users" + (" WHERE full_name LIKE %s OR email LIKE %s OR phone LIKE %s" if search else ""),
            (f"%{search}%",f"%{search}%",f"%{search}%") if search else ()
        )
        total = cur.fetchone()["cnt"]
        cur.close(); db.close()
        return jsonify({"users": rows, "total": total, "page": page, "pages": (total+limit-1)//limit})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/reports")
@admin_required
def admin_reports():
    try:
        page          = int(request.args.get("page",1))
        limit         = 20; offset = (page-1)*limit
        search        = request.args.get("q","").strip()
        status_filter = request.args.get("status","ALL")
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        where, params = [], []
        if search:
            where.append("(r.reported_number LIKE %s OR r.reason LIKE %s OR r.user_name LIKE %s OR r.user_email LIKE %s)")
            params += [f"%{search}%"]*4
        if status_filter != "ALL":
            where.append("r.status=%s"); params.append(status_filter)
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        cur.execute(f"SELECT r.* FROM fraud_reports r {where_sql} ORDER BY r.reported_at DESC LIMIT %s OFFSET %s",
                    params+[limit, offset])
        rows = cur.fetchall()
        for r in rows:
            if r.get("reported_at"): r["reported_at"] = str(r["reported_at"])
        cur.execute(f"SELECT COUNT(*) as cnt FROM fraud_reports r {where_sql}", params)
        total = cur.fetchone()["cnt"]
        cur.close(); db.close()
        return jsonify({"reports": rows, "total": total, "page": page, "pages": (total+limit-1)//limit})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/logs")
@admin_required
def admin_logs():
    try:
        page   = int(request.args.get("page",1))
        limit  = 30; offset = (page-1)*limit
        search = request.args.get("q","").strip()
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        if search:
            cur.execute(
                """SELECT * FROM check_logs WHERE query LIKE %s OR user_name LIKE %s OR query_type LIKE %s
                   ORDER BY checked_at DESC LIMIT %s OFFSET %s""",
                (f"%{search}%",f"%{search}%",f"%{search}%", limit, offset)
            )
        else:
            cur.execute("SELECT * FROM check_logs ORDER BY checked_at DESC LIMIT %s OFFSET %s",(limit, offset))
        rows = cur.fetchall()
        for r in rows:
            if r.get("checked_at"): r["checked_at"] = str(r["checked_at"])
        cur.execute(
            "SELECT COUNT(*) as cnt FROM check_logs" + (" WHERE query LIKE %s OR user_name LIKE %s OR query_type LIKE %s" if search else ""),
            (f"%{search}%",f"%{search}%",f"%{search}%") if search else ()
        )
        total = cur.fetchone()["cnt"]
        cur.close(); db.close()
        return jsonify({"logs": rows, "total": total, "page": page, "pages": (total+limit-1)//limit})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/reported-numbers")
@admin_required
def admin_reported_numbers():
    try:
        page   = int(request.args.get("page",1))
        limit  = 20; offset = (page-1)*limit
        search = request.args.get("q","").strip()
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        if search:
            cur.execute(
                "SELECT * FROM reported_numbers WHERE phone_number LIKE %s ORDER BY report_count DESC LIMIT %s OFFSET %s",
                (f"%{search}%", limit, offset)
            )
        else:
            cur.execute("SELECT * FROM reported_numbers ORDER BY report_count DESC LIMIT %s OFFSET %s",(limit, offset))
        rows = cur.fetchall()
        for r in rows:
            if r.get("last_reported"): r["last_reported"] = str(r["last_reported"])
        cur.execute(
            "SELECT COUNT(*) as cnt FROM reported_numbers" + (" WHERE phone_number LIKE %s" if search else ""),
            (f"%{search}%",) if search else ()
        )
        total = cur.fetchone()["cnt"]
        cur.close(); db.close()
        return jsonify({"numbers": rows, "total": total, "page": page, "pages": (total+limit-1)//limit})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/mark-number", methods=["POST"])
@admin_required
def admin_mark_number():
    data   = request.json or {}
    phone  = data.get("phone","")
    status = data.get("status","")
    if status not in ("CONFIRMED_FRAUD","SAFE","UNVERIFIED"):
        return jsonify({"error": "Invalid status"}), 400
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute("UPDATE reported_numbers SET status=%s, admin_verified=1 WHERE phone_number=%s",(status, phone))
        if status == "CONFIRMED_FRAUD":
            cur.execute("UPDATE fraud_reports SET status='CONFIRMED_FRAUD' WHERE reported_number=%s",(phone,))
        elif status == "SAFE":
            cur.execute("UPDATE fraud_reports SET status='SAFE' WHERE reported_number=%s AND status='PENDING'",(phone,))
        db.commit(); cur.close(); db.close()
        return jsonify({"success": True, "message": f"Number marked as {status}"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/delete-report/<int:report_id>", methods=["POST"])
@admin_required
def admin_delete_report(report_id):
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT reported_number FROM fraud_reports WHERE id=%s",(report_id,))
        row = cur.fetchone()
        if not row:
            return jsonify({"error": "Report not found"}), 404
        phone = row["reported_number"]
        cur.close()  # close select cursor before opening delete cursor
        cur2  = db.cursor()
        cur2.execute("DELETE FROM fraud_reports WHERE id=%s",(report_id,))
        cur2.execute(
            "UPDATE reported_numbers SET report_count=GREATEST(0,report_count-1), unique_reporters=GREATEST(0,unique_reporters-1) WHERE phone_number=%s",
            (phone,)
        )
        db.commit(); cur2.close(); db.close()
        return jsonify({"success": True, "message": "Report deleted successfully."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/delete-user/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    try:
        db  = get_db(); cur = db.cursor()
        cur.execute("UPDATE users SET is_active=0 WHERE id=%s",(user_id,))
        db.commit(); cur.close(); db.close()
        return jsonify({"success": True, "message": "User deactivated successfully."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/export-reports")
@admin_required
def export_reports():
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT * FROM fraud_reports ORDER BY reported_at DESC")
        rows = cur.fetchall(); cur.close(); db.close()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID","Reported Number","Reason","Description","User Name","User Email","User ID","Reporter IP","Status","Reported At"])
        for r in rows:
            writer.writerow([r.get("id"),r.get("reported_number"),r.get("reason"),r.get("description"),
                             r.get("user_name"),r.get("user_email"),r.get("user_id"),
                             r.get("reporter_ip"),r.get("status"),str(r.get("reported_at"))])
        resp = make_response(output.getvalue())
        resp.headers["Content-Disposition"] = "attachment; filename=fraud_reports.csv"
        resp.headers["Content-type"] = "text/csv"
        return resp
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/api/export-users")
@admin_required
def export_users():
    try:
        db  = get_db(); cur = db.cursor(pymysql.cursors.DictCursor)
        cur.execute("SELECT id, full_name, email, phone, created_at, is_active FROM users ORDER BY created_at DESC")
        rows = cur.fetchall(); cur.close(); db.close()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID","Full Name","Email","Phone","Registered At","Active"])
        for r in rows:
            writer.writerow([r.get("id"),r.get("full_name"),r.get("email"),r.get("phone"),str(r.get("created_at")),r.get("is_active")])
        resp = make_response(output.getvalue())
        resp.headers["Content-Disposition"] = "attachment; filename=users.csv"
        resp.headers["Content-type"] = "text/csv"
        return resp
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Anthropic API Key (set in environment variable for security) ───────────────
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")

# ══════════════════════════════════════════════════════════════════════════════
# SCAMBOT — proxied through Flask so API key stays on server
# ══════════════════════════════════════════════════════════════════════════════

BOT_SYSTEM_PROMPT = (
    "You are ScamBot, a helpful fraud awareness assistant for India. "
    "You answer questions about online scams, fraud, cybercrime, and digital safety. "
    "You support English, Hindi, and Marathi. "
    "Keep answers concise (2-4 sentences). Use simple language. "
    "If asked about a specific phone number or URL, suggest using the Scam Checker tool. "
    "Always end with a safety tip or remind users to report fraud at 1930 or cybercrime.gov.in."
)

@app.route("/api/scambot", methods=["POST"])
@user_required
def api_scambot():
    if not ANTHROPIC_API_KEY:
        return jsonify({"error": "ScamBot is not configured. Please set the ANTHROPIC_API_KEY environment variable on the server."}), 503
    data     = request.json or {}
    messages = data.get("messages", [])
    if not messages:
        return jsonify({"error": "No messages provided"}), 400
    try:
        resp = http_requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key":         ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type":      "application/json",
            },
            json={
                "model":      "claude-sonnet-4-20250514",
                "max_tokens": 300,
                "system":     BOT_SYSTEM_PROMPT,
                "messages":   messages,
            },
            timeout=30,
        )
        resp.raise_for_status()
        result = resp.json()
        reply  = result.get("content", [{}])[0].get("text", "Sorry, I could not respond. Please try again.")
        return jsonify({"reply": reply})
    except http_requests.exceptions.Timeout:
        return jsonify({"error": "ScamBot timed out. Please try again."}), 504
    except Exception as e:
        return jsonify({"error": f"ScamBot error: {str(e)}"}), 500

# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)