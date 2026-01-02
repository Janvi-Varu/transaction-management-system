from flask import Flask, render_template, session, redirect, request, url_for, flash, send_file, abort
import time, random, sqlite3, smtplib, requests
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from email.message import EmailMessage
import os, re
from datetime import date
from openpyxl import Workbook
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = "SECRET_KEY" 
DB = "database.db"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "janvivaru34@gmail.com" # from which you want to send the email
SMTP_PASS = "qbmnjmbjpzkujsdv" 
SENDER_EMAIL = SMTP_USER

LOCK_DURATION = 15 * 60  #15 Minutes
OTP_VALIDITY = 60 #1 minute

ts = URLSafeTimedSerializer(app.secret_key)


def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
                    fullname TEXT,
                    username TEXT PRIMARY KEY,
                    password TEXT,
                    email TEXT,
                    phone TEXT,
                    failed_pw_attempts INTEGER DEFAULT 0,
                    failed_otp_attempts INTEGER DEFAULT 0,
                    fake_mode INTEGER DEFAULT 0,
                    otp TEXT,
                    otp_expiry INTEGER DEFAULT 0,
                    role TEXT DEFAULT 'user'
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS ip_blocks (
                    ip TEXT PRIMARY KEY,
                    block_until INTEGER
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    pid TEXT,
                    name TEXT,
                    trans_number TEXT UNIQUE,
                    amount REAL,
                    brokerage REAL,
                    interest REAL,
                    duration INTEGER,
                    calculation REAL, 
                    status TEXT,
                    start_date DATE,
                    is_active INTEGER DEFAULT 1,
                    category_id INTEGER DEFAULT 1,
                    FOREIGN KEY(pid) REFERENCES parties(pid)
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS parties(
                    pid TEXT PRIMARY KEY,
                    username TEXT,
                    name TEXT NOT NULL,
                    transaction_id TEXT,
                    date DATE
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS rojmel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    ref_id TEXT, 
                    entry_date DATE,
                    entry_time TEXT,
                    module TEXT,
                    transaction_type TEXT,         
                    purpose TEXT,    
                    category TEXT, 
                    amount REAL,
                    balance REAL,
                    image TEXT,
                    description TEXT
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS renew_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trans_number TEXT,
                    renew_date DATE,
                    paid_amount REAL
                ) """)
    c.execute("""CREATE TABLE IF NOT EXISTS income_categories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT UNIQUE NOT NULL 
                ) """)
    c.execute("""CREATE TABLE IF NOT EXISTS expense_categories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT UNIQUE NOT NULL
                ) """)
    conn.commit()

    c.execute("INSERT OR IGNORE INTO users (username,password,email,fake_mode, role) VALUES (?,?,?,?,?)",
              ("Janvi", "Janviv@4", "janvivaru44@gmail.com", 0, "admin"))
    c.execute("INSERT OR IGNORE INTO users (username,password,email,phone,fake_mode) VALUES (?,?,?,?,?)",
              ("fake_user", "fakepass", "fake@example.com", "8888888888", 1))
    # c.execute("DELETE FROM users WHERE username=?", ("Raj",))
    conn.commit()
    conn.close()

UPLOAD_FOLDER = "static/uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def get_last_balance(db):
    row = db.execute("SELECT balance FROM rojmel WHERE username=? ORDER BY id DESC LIMIT 1", (session['username'],)).fetchone()
    return row["balance"] if row else 0

def add_ledger_entry(db, ref_id, module, txn_type, purpose, category, amount, description="", image=None):
    last_balance = get_last_balance(db)

    if txn_type in ("Credit", "Deposit", "Cash"):
        new_balance = last_balance + amount
    else:
        new_balance = last_balance - amount

    db.execute("INSERT INTO rojmel (username, ref_id, entry_date, entry_time, module, transaction_type, purpose, category, amount, balance, image, description) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", 
                (
                    session['username'],
                    ref_id,
                    today(),
                    time.strftime("%H:%M:%S"),
                    module,
                    txn_type,
                    purpose,
                    category,
                    amount,
                    new_balance,
                    image, 
                    description
               ))

def today():
    return date.today().isoformat()

def db_get_user(username):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT username,password,email,phone,failed_pw_attempts,failed_otp_attempts,fake_mode,otp,otp_expiry,role FROM users WHERE username=?",
              (username,))
    row = c.fetchone()
    conn.close()
    return row

def db_update(query, params=()):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute(query, params)
    conn.commit()
    conn.close()

def ip_blocked(ip):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT block_until FROM ip_blocks WHERE ip=?", (ip,))
    row = c.fetchone()
    conn.close()
    if row:
        return row[0] > int(time.time())
    return False

def block_ip(ip, seconds=LOCK_DURATION):
    until = int(time.time()) + seconds
    db_update("INSERT OR REPLACE INTO ip_blocks (ip,block_until) VALUES (?,?)", (ip, until))

def now_ts():
    return int(time.time())

def validate_password(password):
    errors = []

    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")

    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
        
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter.")
    
    if not re.search(r"[0-9]", password):
        errors.append("Password must contain at least one number.")
    
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        errors.append("Password must contain at least one special character.")

    return errors

def send_reset_email(to_email, token):
    link = url_for("reset_password", token=token, _external=True)
    subject = "Password reset"
    body = f"Click the link to reset your password (valid 1 hour): {link}"
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = SENDER_EMAIL
        msg["To"] = to_email
        msg.set_content(body)

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        app.logger.info("Reset email sent to %s", to_email)
    except Exception as e:
        app.logger.error("Failed to send email: %s", e)

def send_otp_email(to_email, otp):
    try:
        msg = EmailMessage()
        msg["Subject"] = "Your OTP Verification Code"
        msg["From"] = SENDER_EMAIL
        msg["To"] = to_email

        msg.set_content(f""" 
        Hello,

        Your One-Time Password (OTP) is:

        {otp} 

        This OTP is valid for 1 minute.
        Do not share it with anyone.

        Regards,
        Secure System
        """)  

        msg.add_alternative(f""" 
        <html>
        <body style="font-family: Arial, sans-serif; background-color:#f4f6f8; padding:20px;">
            <div style="max-width:500px; margin:auto; background:#ffffff; padding:20px; border-radius:8px;">
                <p>Hello,</p>

                <p>Your One-Time Password (OTP) is:</p>

                <div style="font-size:28px; font-weight:bold; color:#2c3e50; text-align:center; letter-spacing:4px;">
                    {otp}
                </div>

                <p>This OTP is valid for <b>1 minute</b>.</p>

                <p style="color:red;"><b>Do not share it with anyone.</b></p>

                <br>
                <p>Regards,<br>
                <b>Secure System</b></p>
            </div>
        </body>
        </html>
        """, subtype="html")

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)

        return True
    
    except Exception as e:
        print("OTP Email Error: ", e)
        return False

def get_reminders():
    db = get_db()
    return db.execute("SELECT t.pid, p.name, t.start_date, t.duration, date(t.start_date, '+' || t.duration || ' months') AS due_date FROM transactions t JOIN parties p ON t.pid = p.pid WHERE t.username=? AND t.status = 'Active' AND date(t.start_date, '+' || t.duration || ' months') BETWEEN date('now') AND date('now', '+3 months') ORDER BY due_date ASC ", (session['username'],)).fetchall()
    # return db.execute("SELECT t.pid, p.name, t.start_date, t.duration FROM transactions t JOIN parties p ON t.pid = p.pid WHERE status = 'Active' LIMIT 1 ").fetchall()

def calculate_transaction(principal, interest_rate, months, brokerage_rate):
    interest_amount = (principal * interest_rate * months) / 100
    brokerage_amount = (principal * brokerage_rate) / 100
    monthly_interest = (principal * interest_rate) / 100

    total_due = principal + interest_amount + brokerage_amount

    return {
        "interest": round(interest_amount, 2),
        "brokerage": round(brokerage_amount, 2),
        "monthly_interest": round(monthly_interest, 2),
        "total": round(total_due, 2)
    }

def get_opening_balance(db, day):
    row = db.execute("SELECT balance FROM rojmel WHERE username=? AND entry_date < ? ORDER BY id DESC LIMIT 1", (session['username'], day,)).fetchone()
    return row['balance'] if row else 0

def admin_required(fn):
    def wrapper(*args, **kwargs):
        if 'username' not in session:
            flash("Please login first", "warning")
            return redirect(url_for("login"))

        user = db_get_user(session["username"])

        if user and user[-1] != "admin":
            flash("Admin access required", "danger")
            return redirect(url_for("dashboard"))
        
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper

@app.route("/admin/make-admin-action", methods=["POST"])
@admin_required
def make_admin_action():
    db = get_db()
    username = request.form.get("username").strip()

    if not username:
        flash("Please enter a username", "warning")
        return redirect(url_for("dashboard"))

    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("SELECT role FROM users WHERE username=?", (username,))
    user = c.fetchone()

    if not user:
        conn.close()
        flash("User not found", "danger")
        return redirect(url_for("dashboard"))
        
    if user["role"] == "admin":
        conn.close()
        flash("⚠️ User is already an admin", "warning")
        return redirect(url_for("dashboard"))

    c.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
    conn.commit()
    conn.close()

    flash(f"✅ {username} is now an Admin", "success")
    return redirect(url_for("dashboard"))
    
    # users = db.execute("SELECT username FROM users WHERE role!='admin' ").fetchall()

    # return render_template("dashboard.html", users=users)  

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")
        confirm = request.form.get("confirm")
        email = request.form.get("email").strip()

        if password != confirm:
            flash("Password and Confirm Password do not match", "danger")
            return render_template("register.html")
        
        password_errors = validate_password(password)
        if password_errors:
            for err in password_errors:
                flash(err, "danger")
            return render_template("register.html")

        conn = sqlite3.connect(DB)
        c = conn.cursor()

        c.execute("SELECT username FROM users WHERE username=?", (username,))
        if c.fetchone():
            conn.close()
            flash("Username already exists. Please login instead", "danger")
            return render_template("register.html")

        c.execute("""
            INSERT INTO users (username, password, email, phone, fake_mode)
            VALUES (?, ?, ?, ?, 0)
        """, (username, password, email, ""))

        conn.commit()
        conn.close()

        flash("Registration successful. Please login", "success")
        return redirect(url_for("login"))

    return render_template("register.html", msg=None)

@app.route("/", methods=["GET","POST"])
def login():
    ip = request.remote_addr
    if ip_blocked(ip):
        return render_template("login.html", msg="Your IP is blocked for 15 minutes due to wrong attempts.")
    
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = db_get_user(username)
        
        if not user:
            flash("Invalid credentials.", "warning")
            return render_template("login.html")

        (u, pw, email, phone, failed_pw, failed_otp, fake_mode, otp_stored, otp_expiry, role) = user

        if fake_mode:
            session["username"] = username
            return redirect(url_for("fake_data"))

        if password != pw:
            failed_pw += 1
            if failed_pw >= 3:
                db_update("UPDATE users SET failed_pw_attempts=? WHERE username=?", (failed_pw, username))
                block_ip(ip)
                flash("Account locked for 15 minutes due to 3 wrong password attempts", "danger")
                return render_template("login.html")
            else:
                db_update("UPDATE users SET failed_pw_attempts=? WHERE username=?", (failed_pw, username))
                flash(f"Wrong password! Attempts: {failed_pw}/3. IP blocked for 15 minutes after 3 attempts", "warning")
                return render_template("login.html")
        
        db_update("UPDATE users SET failed_pw_attempts=0 WHERE username=?", (username,))

        session["role"] = role

        otp = str(random.randint(1000,9999))
        expiry = now_ts() + OTP_VALIDITY

        db_update("UPDATE users SET otp=?, otp_expiry=?, failed_otp_attempts=0 WHERE username=?",(otp, expiry, username))

        send_otp_email(email, otp)

        session['username'] = username
        session['otp_verified'] = False 
        flash("OTP sent to your email.", "info")
        return redirect(url_for("otp_page"))
    
    return render_template("login.html", msg=None)

@app.route('/otp', methods=['GET','POST'])
def otp_page():
    username = session.get("username")
    if not username:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    user = db_get_user(username)

    if not user:
        return redirect(url_for("login"))

    (u, pw, email, phone, failed_pw, failed_otp, fake_mode, otp_stored, otp_expiry, role) = user

    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()

        if not otp_stored or not otp_expiry or now_ts() > otp_expiry:
            flash("OTP expired. Please resend the OTP.", "warning")
            return redirect(url_for("otp_page"))
        
        if entered_otp == str(otp_stored):
            db_update("UPDATE users SET failed_otp_attempts=0, otp=NULL, otp_expiry=0 WHERE username=?", (username,))

            session['otp_verified'] = True 

            if fake_mode:
                return redirect(url_for("fake_data"))
            flash("OTP verified successfully ✔", "success")

            # if role == "admin":
            #     return redirect(url_for("make_admin"))
            # else:
            return redirect(url_for("dashboard"))
        
        failed_otp = int(failed_otp or 0) + 1
        attemps_left = 3 - failed_otp
        if failed_otp >= 3:
            ip = request.remote_addr
            db_update("UPDATE users SET failed_otp_attempts=?, otp=NULL, otp_expiry=0 WHERE username=?", (failed_otp, username))
            block_ip(ip)
            return render_template("otp.html", msg="3 times wrong OTP attempts. Account locked for 15 minutes")
        
        db_update("UPDATE users SET failed_otp_attempts=? WHERE username=?", (failed_otp, username))
        return render_template("otp.html", msg=f"Wrong OTP. Attempts left: {attemps_left}/3. IP will blocked for 15 minutes after 3 attempts.")
    return render_template("otp.html", msg=None)

@app.route("/api/generateOTP", methods=["POST"])
def generate_otp_api():
    data = request.json
    username = data.get("username")

    if not username:
        return {"status": "error", "message": "Username required"}, 400
    
    otp = str(random.randint(1000, 9999))
    expiry = now_ts() + OTP_VALIDITY

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT email FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()

    if not row:
        return {"status": "error", "message": "User not found"}, 404

    email = row[0]

    db_update("UPDATE users SET otp=?, otp_expiry=?, failed_otp_attempts=0 WHERE username=?", (otp,expiry,username))

    if not send_otp_email(email, otp):
        return {"status": "error", "message": "Failed to send OTP"}, 500

    return {"status": "success", "message": "OTP sent via email"}, 200

@app.route("/resend", methods=["GET"])
def resend_otp():
    username = session.get("username")

    if not username:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    otp = str(random.randint(1000,9999))
    expiry = now_ts() + OTP_VALIDITY

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT email FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()

    if not row:
        flash("User email not found", "danger")
        return redirect(url_for("login"))

    email = row[0]

    db_update("UPDATE users SET otp=?, otp_expiry=?, failed_otp_attempts=0 WHERE username=?", (otp, expiry, username))
    send_otp_email(email, otp)

    flash("New OTP has been sent to your email", "info")
    return redirect(url_for("otp_page"))

@app.route("/forgot", methods=["GET","POST"])
def forgot():
    if request.method == 'POST':
        email = request.form.get("email", "").strip()

        conn = sqlite3.connect(DB)
        c = conn.cursor()
        c.execute("SELECT username FROM users WHERE email=?", (email,))
        row = c.fetchone()
        conn.close()

        if not row:
            flash("No user with that email", "danger")
            return render_template("forgot.html")
        username = row[0]
        token = ts.dumps(username, salt="password-reset-salt")
        send_reset_email(email,token)
        flash("Password reset link sent to your email.", "info")
        return redirect(url_for("login"))
    return render_template("forgot.html")

@app.route("/reset/<token>", methods=["GET","POST"])
def reset_password(token):
    try:
        username = ts.loads(token, salt="password-reset-salt", max_age=3600) # 1 hour
    except SignatureExpired:
        return "The reset link has expired"
    except BadSignature:
        return "Invalid reset token"

    if request.method == 'POST':
        p1 = request.form.get("password")
        p2 = request.form.get("confirm")

        if not p1 or p1 != p2:
            flash("Passwords do not match", "danger")
            return render_template("reset.html")

        password_errors = validate_password(p1)
        if password_errors:
            for err in password_errors:
                flash(err, "danger")
            return render_template("reset.html")

        db_update("UPDATE users SET password=? WHERE username=?", (p1,username))
        flash("Password changed. You can login now.", "success")
        return redirect(url_for("login"))
    
    return render_template("reset.html")

@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    if not session.get('otp_verified'):
        return redirect(url_for("otp_page"))

    users_for_admin = []

    today_str = date.today().isoformat()
    db = get_db()
    cur = db.cursor()

    total_parties = cur.execute("SELECT COUNT(*) FROM parties WHERE username=?", (session['username'],)).fetchone()[0]
    active_accounts = cur.execute("SELECT COUNT(*) FROM transactions WHERE is_active = 1 AND username=?", (session['username'],)).fetchone()[0]
    inactive_accounts = cur.execute("SELECT COUNT(*) FROM transactions WHERE is_active = 0 AND username=?", (session['username'],)).fetchone()[0]

    today_str = time.strftime("%Y-%m-%d")

    today_new = cur.execute("SELECT COUNT(*) FROM transactions WHERE date(start_date)=? AND status='Active' AND username=? ", (today_str, session['username'])).fetchone()[0]
    today_renew = cur.execute("SELECT COUNT(*) FROM transactions WHERE date(start_date)=? AND status = 'Renew' AND username=? ", (today_str, session['username'])).fetchone()[0]
    today_return = cur.execute("SELECT COUNT(*) FROM transactions WHERE status = 'Closed' AND date(start_date)<=? AND username=? ", (today_str, session['username'])).fetchone()[0]
    today_cash = cur.execute("SELECT IFNULL(SUM(CASE WHEN transaction_type IN('Credit', 'Deposit', 'Cash')THEN amount ELSE -amount END),0) FROM rojmel WHERE entry_date=? AND username=?",(today_str, session['username'])).fetchone()[0]
    today_transactions = cur.execute("SELECT COUNT(*) FROM rojmel WHERE entry_date=? AND username=?", (today_str, session['username'])).fetchone()[0]
    total_cash = get_last_balance(db)
    transactions = cur.execute("SELECT t.id,t.pid,p.name,t.trans_number,t.amount,t.brokerage,t.interest,t.duration,t.calculation,t.status,t.start_date FROM transactions t JOIN parties p ON t.pid = p.pid WHERE t.username=? ORDER BY t.id DESC LIMIT 10", (session['username'],)).fetchall()
    reminders = get_reminders()

    due_transactions = db.execute("SELECT * FROM  transactions WHERE status='Active' AND username=? AND date(start_date, '+' || duration || ' months') <= date(?)", (session['username'], today_str)).fetchall()

    daily_rows = cur.execute("SELECT entry_date, SUM(CASE WHEN transaction_type IN ('Credit', 'Debit', 'Cash') THEN amount ELSE -amount END) as total FROM rojmel WHERE username=? GROUP BY entry_date ORDER BY entry_date DESC LIMIT 7", (session['username'],)).fetchall()

    daily_labels = [r['entry_date'] for r in reversed(daily_rows)]
    daily_values = [r['total'] for r in reversed(daily_rows)]

    monthly_rows = cur.execute("SELECT strftime('%Y-%m', entry_date) as month, SUM(CASE WHEN transaction_type IN ('Credit', 'Deposit', 'Cash') THEN amount ELSE -amount END) as total FROM rojmel WHERE username=? GROUP BY month ORDER BY month", (session['username'],)).fetchall()

    monthly_labels = [r['month'] for r in monthly_rows]
    monthly_values = [r['total'] for r in monthly_rows]

    if session.get("role") == "admin":
        users_for_admin = get_db().execute("SELECT username FROM users WHERE role!='admin' ").fetchall()

    return render_template("dashboard.html", 
                            total_parties=total_parties, 
                            active_accounts=active_accounts, 
                            inactive_accounts=inactive_accounts, 
                            today_new=today_new, 
                            today_renew=today_renew,
                            today_return=today_return,
                            today_cash=today_cash, 
                            today_transactions = today_transactions,
                            total_cash=total_cash, 
                            transactions=transactions,
                            reminders = reminders,
                            daily_labels=daily_labels,
                            daily_values=daily_values,
                            monthly_labels=monthly_labels,
                            monthly_values=monthly_values,
                            users_for_admin = users_for_admin
                        )

@app.route("/add-party", methods=["GET","POST"])
def add_party():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))
        
    if not session.get('otp_verified'):
        return redirect(url_for("otp_page"))

    db = get_db()

    if request.method == "POST":
        name = request.form.get("name")
        pid = "P" + str(random.randint(1000,9999))
        transaction_id = "T" + str(random.randint(10000,99999))
        date_val = today()

        db.execute(
            "INSERT INTO parties (pid, username, name, transaction_id, date) VALUES (?,?,?,?,?)",
            (pid, session['username'], name, transaction_id, date_val)
        )
        db.commit()
        flash("Party added successfully","success")
        return redirect(url_for("add_party"))

    PER_PAGE = 5
    page = request.args.get("page", 1, type=int)
    offset = (page - 1) * PER_PAGE

    total_parties = db.execute("SELECT COUNT(*) FROM parties WHERE username=?", (session['username'],)).fetchone()[0]
    total_pages = (total_parties + PER_PAGE - 1) // PER_PAGE

    parties = db.execute("SELECT * FROM parties WHERE username=? ORDER BY date DESC LIMIT ? OFFSET ?", (session['username'], PER_PAGE, offset)).fetchall()
    return render_template("add_party.html", parties=parties, page=page, total_pages=total_pages)

@app.route("/add-transaction", methods=["GET","POST"])
def add_transaction():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))
        
    if not session.get('otp_verified'):
        return redirect(url_for("otp_page"))

    db = get_db()
    parties = db.execute("SELECT pid, name FROM parties WHERE username=?", (session['username'],)).fetchall()

    if request.method == "POST":
        pid = request.form.get("pid")

        party = db.execute("SELECT name FROM parties WHERE pid=?", (pid,)).fetchone()

        if not party:
            flash("Invalid Party selected", "danger")
            return redirect(url_for("add_transaction"))
        name = party["name"]

        amount = float(request.form["amount"])
        interest_rate = float(request.form["interest"])
        brokerage_rate = float(request.form["brokerage"])
        duration = int(request.form["duration"])
        start_date = request.form.get("date")

        if start_date > date.today().isoformat():
            flash("❌ You cannot add income for a future date. Please select today's date.", "danger")
            return redirect(url_for("add_transaction"))

        start_time = request.form.get("time")
        description = request.form.get("description")

        calc = calculate_transaction(amount, interest_rate, duration, brokerage_rate)
        trans_number = "TXN" + str(random.randint(100000,999999))

        db.execute("""
            INSERT INTO transactions
            (username,pid,name,trans_number,amount,brokerage,interest,duration,calculation,status,start_date,is_active, category_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            session['username'],
            pid,
            name,
            trans_number,
            amount,
            calc["brokerage"],
            calc["interest"],
            duration,
            calc["total"],
            "Active",
            start_date,
            1,
            1
        ))

        db.commit()

        add_ledger_entry(
            db=db,
            ref_id=trans_number,
            module="Income",
            txn_type="Credit",
            purpose="New",
            category="Loan Given",
            amount=amount,
            description=f"New loan given to {name}"
        )
        db.commit()

        flash("New transaction created","success")
        return redirect(url_for("dashboard"))

    return render_template("add_transaction.html", parties=parties)

@app.route("/transaction/renew/<int:id>")
def renew_transaction(id):
    if "username" not in session :
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    db = get_db()
    t = db.execute("SELECT * FROM transactions WHERE id=?", (id,)).fetchone()

    if not t:
        flash("Transaction not found","danger")
        return redirect(url_for("dashboard"))

    interest = float(request.args.get("interest", t["interest"]))
    brokerage = float(request.args.get("brokerage", t["brokerage"]))

    paid = interest + brokerage
    db.execute("INSERT INTO renew_history (trans_number, renew_date, paid_amount) VALUES (?,?,?)", (t["trans_number"], today(), paid))

    add_ledger_entry(
        db=db,
        ref_id=t["trans_number"],
        module="Renew",
        txn_type="Credit",
        purpose="Renew",
        category="Interest Payment",
        amount=paid,
        description=f"Interest & Brokerage paid by {t['name']}"
    )

    db.execute("UPDATE transactions SET status='Renew', interest=?, brokerage=?, start_date=?,is_active=1 WHERE id=?", (interest, brokerage, today(), id))

    db.commit()
    flash(f"Transaction renewed successfully. Paid ₹{paid}","success")
    return redirect(url_for("dashboard"))
    

@app.route("/transaction/close/<int:id>")
def close_transaction(id):
    if "username" not in session:
        flash("Please login first", "warning") 
        return redirect(url_for("login"))

    db = get_db()
    t = db.execute("SELECT * FROM transactions WHERE id=?", (id,)).fetchone()

    total_paid = t["amount"] + t["interest"] + t["brokerage"]

    add_ledger_entry(
        db=db,
        ref_id=t["trans_number"],
        module="Close",
        txn_type="Debit",
        purpose="Close",
        category="Loan Closure",
        amount=total_paid,
        description=f"Loan closed for {t['name']}"
    )

    db.execute("UPDATE transactions SET status='Closed', is_active = 0 WHERE id=?", (id,))
    
    db.commit()
    flash("Transaction closed successfully", "success")
    return redirect(url_for("dashboard"))

@app.route("/transaction/view/<int:id>", methods=["GET","POST"])
def view_transaction(id):
    if session.get("role") != "admin":
        flash("Only admin can edit interest/brokerage", "danger")
        return redirect(url_for("dashboard"))

    db = get_db()
    t = db.execute("SELECT t.id,t.pid,p.name,t.trans_number,t.amount,t.interest,t.brokerage,t.duration,t.calculation,t.status,t.start_date FROM transactions AS t JOIN parties AS p ON p.pid = t.pid WHERE id=?", (id,)).fetchone()

    if not t:
        flash("Transaction not fount", "danger")
        return redirect(url_for("dashboard"))
    
    history = db.execute("SELECT * FROM renew_history WHERE trans_number=? ORDER BY id DESC", (t["trans_number"],)).fetchall()
    
    if request.method == "POST":
        interest = request.form['interest']
        brokerage = request.form['brokerage']
        start_date = request.form.get("start_date")

        if start_date and start_date > date.today().isoformat():
            flash("❌ You cannot set a future date for a transaction.", "danger")
            return redirect(url_for("view_transaction", id=id))

        db.execute("UPDATE transactions SET interest=?, brokerage=?, start_date WHERE id=?", (interest, brokerage, start_date, id))

        db.commit()
        flash("Transaction updated", "success")
        return redirect(url_for("dashboard"))
    
    return render_template('view_transaction.html', t=t, history=history)

@app.route("/transactions")
def transactions_list():
    if session.get("role") != "admin":
        abort(403)

    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    if not session.get("otp_verified"):
        return redirect(url_for("otp_page"))

    q = request.args.get("q", "").strip()
    start = request.args.get("start_date")
    end = request.args.get("end_date")

    db = get_db()
    query = "SELECT t.id, t.pid, p.name, t.trans_number, t.amount, t.interest, t.brokerage, t.duration, t.calculation, t.status, t.start_date FROM transactions AS t JOIN parties AS p ON p.pid = t.pid WHERE t.username = ?"
    params = [session['username']]

    if q:
        query += " AND (t.pid LIKE ? OR p.name LIKE ? OR t.trans_number LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%", f"%{q}%"])

    if start:
        query += " AND date(start_date) >= date(?)"
        params.append(start)

    if end:
        query += " AND date(start_date) <= date(?)"
        params.append(end)

    query += " ORDER BY id DESC"

    transactions = db.execute(query, params).fetchall()

    msg = request.args.get("msg")

    if msg == "active":
        count = db.execute(
            "SELECT COUNT(*) FROM transactions WHERE is_active = 1 AND username=?", (session['username'],)
        ).fetchone()[0]
        flash(f"✅ Total Active Accounts: {count}", "success")

    elif msg == "inactive":
        count = db.execute(
            "SELECT COUNT(*) FROM transactions WHERE is_active = 0 AND username=?", (session['username'],)
        ).fetchone()[0]
        flash(f"❌ Total Inactive Accounts: {count}", "danger")

    elif msg == "today_new":
        count = db.execute(
            "SELECT COUNT(*) FROM transactions WHERE date(start_date)=date('now') AND status='Active' AND username=?", (session['username'],)
        ).fetchone()[0]
        flash(f"🆕 Today's New Accounts: {count}", "info")

    elif msg == "today_renew":
        count = db.execute(
            "SELECT COUNT(*) FROM transactions WHERE date(start_date)=date('now') AND status='Renew' AND username=?", (session['username'],)
        ).fetchone()[0]
        flash(f"🔁 Today's Renewed Accounts: {count}", "primary")

    elif msg == "today_return":
        count = db.execute(
            "SELECT COUNT(*) FROM transactions WHERE status='Closed' AND date(start_date)<=date('now') AND username=?", (session['username'],)
        ).fetchone()[0]
        flash(f"📦 Today's Returned Accounts: {count}", "warning")
    return render_template("transactions.html", transactions=transactions, q=q, start_date=start, end_date=end)

@app.route("/transactions/export")
def export_transactions():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for('login'))

    db = get_db()
    rows = db.execute("SELECT * FROM transactions WHERE username=? ORDER BY id DESC", (session['username'],)).fetchall()

    wb = Workbook()
    ws = wb.active
    ws.title = "Transactions"

    if rows:
        ws.append(rows[0].keys())
        for r in rows:
            ws.append(list(r))

    file_path = "transactions.xlsx"
    wb.save(file_path)

    return send_file(file_path, as_attachment=True, download_name="transactions.xlsx")

@app.route("/party/view/<pid>")
def view_party(pid):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT * FROM parties WHERE pid=? AND username=?", (pid, session['username']))
    party = cur.fetchone()
    conn.close()

    if not party:
        flash("Party not found", "danger")
        return redirect(url_for("add_party"))

    return render_template("view_party.html", party=party)

@app.route("/party/edit/<pid>", methods=["GET", "POST"])
def edit_party(pid):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    if request.method == "POST":
        name = request.form["name"]
        transaction_id = request.form["transaction_id"]
        date_val = request.form["date"]

        if date_val > date.today().isoformat():
            flash("❌ You cannot select a future date. Please select today's date.", "danger")
            return redirect(url_for("edit_party", pid=pid))

        cur.execute("UPDATE parties SET name=?, transaction_id=?, date=? WHERE pid=?", (name, transaction_id, date_val, pid))

        conn.commit()
        conn.close()

        flash("Party updated successfully", "success")
        return redirect(url_for("add_party"))
        

    cur.execute("SELECT * FROM parties WHERE pid=? AND username=?", (pid, session['username']))
    party = cur.fetchone()
    conn.close()

    if not party:
        flash("Party not found", "danger")
        return redirect(url_for("add_party"))

    return render_template("edit_party.html", party=party)

@app.route("/party/delete/<pid>")
def delete_party(pid):
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    db = get_db()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute("UPDATE transactions SET status='Closed', is_active=0 WHERE pid=? AND username=?", (pid, session['username']))

    cur.execute("DELETE FROM parties WHERE pid=? AND username=?", (pid, session['username']))

    conn.commit()
    conn.close()
    flash("Party deleted and their transactions closed.", "info")
    return redirect(url_for("add_party"))


@app.route("/expense")
def expense_dashboard():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))
        
    if not session.get('otp_verified'):
        return redirect(url_for("otp_page"))

    db = get_db()
    expense_categories = db.execute("SELECT * FROM expense_categories").fetchall()
    today_date = today()

    q = request.args.get("q", "").strip()
    start = request.args.get("start")
    txn_type = request.args.get("type")
    amount = request.args.get("amount")

    query = "SELECT * FROM rojmel WHERE username=?"
    params = [session['username']]

    if q:
        query += " AND (purpose LIKE ? OR category LIKE ? OR module LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%", f"%{q}%"])

    if start:
        query += " AND date(entry_date) >= date(?)"
        params.append(start)

    if txn_type:
        query += " AND transaction_type=?"
        params.append(txn_type)
    
    if amount:
        query += " AND amount=?"
        params.append(amount)

    query += " ORDER BY entry_date DESC, id DESC"

    all_tx = db.execute(query, params).fetchall()
    today_tx = [r for r in all_tx if r['entry_date'] == today_date]
    total_cash = get_last_balance(db)
    today_total = db.execute("SELECT IFNULL(SUM(CASE WHEN transaction_type IN ('Credit','Deposit','Cash')THEN amount ELSE -amount END),0) FROM rojmel WHERE entry_date=? AND username=?", (today_date, session['username'])).fetchone()[0] 
    
    opening_balance = get_opening_balance(db, today_date)
    today_credit = db.execute("SELECT IFNULL(SUM(amount),0) FROM rojmel WHERE entry_date=? AND transaction_type IN ('Credit', 'Deposit', 'Cash') AND username=?", (today_date, session['username'])).fetchone()[0]
    today_debit = db.execute("SELECT IFNULL(SUM(amount),0) FROM rojmel WHERE entry_date=? AND transaction_type='Debit' AND username=? ", (today_date, session['username'])).fetchone()[0]
    closing_balance = opening_balance + today_credit - today_debit

    msg = request.args.get("msg")

    if msg == "today_txn":
        count = db.execute(
            "SELECT COUNT(*) FROM rojmel WHERE entry_date=date('now') AND username=?", (session['username'],)
        ).fetchone()[0]

        amount = db.execute(
            """
            SELECT IFNULL(
                SUM(CASE
                    WHEN transaction_type IN ('Credit','Deposit','Cash')
                    THEN amount
                    ELSE -amount
                END), 0)
            FROM rojmel WHERE entry_date=date('now') AND username=?
            """, (session['username'],)
        ).fetchone()[0]

        flash(
            f"📊 Today's Transactions: {count} | Total Amount: ₹{amount}",
            "info"
        )

    elif msg == "today_cash":
        amount = db.execute(
            """
            SELECT IFNULL(
                SUM(CASE
                    WHEN transaction_type IN ('Credit','Deposit','Cash')
                    THEN amount
                    ELSE -amount
                END), 0)
            FROM rojmel WHERE entry_date=date('now') AND username=?
            """, (session['username'],)
        ).fetchone()[0]

        flash(f"💰 Today's Cash: ₹{amount}", "success")

    elif msg == "total_cash":
        amount = db.execute(
            "SELECT IFNULL(balance, 0) FROM rojmel WHERE username=? ORDER BY id DESC LIMIT 1", (session['username'],)
        ).fetchone()[0]

        flash(f"🏦 Total Cash Balance: ₹{amount}", "dark")

    return render_template("expense.html",today_tx=today_tx, all_tx=all_tx, total_cash=total_cash, today_total=today_total, opening_balance=opening_balance, closing_balance=closing_balance, expense_categories=expense_categories)

@app.route("/expense/add", methods=["POST"])
def add_expense():
    if "username" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))
        
    if not session.get('otp_verified'):
        return redirect(url_for("otp_page"))

    db = get_db()

    ref_id = "R" + str(random.randint(10000, 99999))
    entry_date = request.form['date']

    if entry_date > date.today().isoformat():
        flash("❌ Please add today's date. You cannot add a future date.", "danger")
        return redirect(url_for("expense_dashboard"))

    entry_time = request.form['time']
    module = request.form['module']
    transaction_type = request.form['transaction_type']
    purpose = request.form['title']
    category = request.form['category']
    amount = float(request.form['amount'])
    description = request.form['description']

    if not description:
        if transaction_type in ("Credit", "Deposit", "Cash"):
            description = f"Cash received for {purpose} ({category})"
        else:
            description = f"Cash paid for {purpose} ({category})"

    image_file = request.files.get("image")
    image_name = None
    if image_file and image_file.filename:
        image_name = ref_id + "_" + image_file.filename
        image_file.save(os.path.join(app.config["UPLOAD_FOLDER"], image_name))
    
    row = db.execute("SELECT IFNULL(balance,0) AS balance FROM rojmel WHERE username=? ORDER BY id DESC LIMIT 1",(session["username"],)).fetchone()
    last_balance = row['balance'] if row else 0

    if transaction_type in ("Credit", "Deposit", "Cash"):
        balance = last_balance + amount
    else:
        balance = last_balance - amount

    db.execute("INSERT INTO rojmel (username, ref_id, entry_date, entry_time, module, transaction_type, purpose, category, amount, balance, image, description) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", 
                (
                   session['username'], ref_id, entry_date, entry_time, module, transaction_type, purpose, category, amount, balance, image_name, description
                ))
    db.commit()
    flash(f"{module} added successfully", "success")
    return redirect(url_for("expense_dashboard"))

@app.route("/expense/edit/<int:id>", methods=["GET","POST"])
def edit_expense(id):
    db = get_db()
    tx = db.execute("SELECT * FROM rojmel WHERE id=?", (id,)).fetchone()

    if not tx:
        flash("Entry not found", "danger")
        return redirect(url_for("expense_dashboard"))

    if request.method == "POST":
        db.execute("UPDATE rojmel SET purpose=?, category=?, amount=? WHERE id=?",
        (
            request.form['purpose'],
            request.form['category'],
            float(request.form['amount']),
            id
        ))
        db.commit()
        flash("Expense updated", "success")
        return redirect(url_for("expense_dashboard"))

    return render_template("edit_expense.html", tx=tx)

@app.route("/expense/delete/<int:id>")
def delete_expense(id):
    db = get_db()
    db.execute("DELETE FROM rojmel WHERE id=?", (id,))
    db.commit()
    flash("Expense deleted", "info")
    return redirect(url_for("expense_dashboard"))

@app.route("/transactions/today")
def transactions_today():
    if "username" not in session:
        return redirect(url_for("login"))
    if not session.get("otp_verified"):
        return redirect(url_for("otp_page"))

    db = get_db()
    today_date = today()

    rows = db.execute("SELECT * FROM rojmel WHERE entry_date=? AND username=? ORDER BY id DESC",(today_date, session['username'])).fetchall()
    return render_template("transactions_today.html", rows=rows, today_date=today_date)

@app.route("/transactions/all")
def transactions_all():
    if "username" not in session:
        return redirect(url_for("login"))
    if not session.get("otp_verified"):
        return redirect(url_for("otp_page"))

    db = get_db()

    q = request.args.get("q", "").strip()
    start = request.args.get("start")
    ttype = request.args.get("type")
    amount = request.args.get("amount")

    query = "SELECT * FROM rojmel WHERE username=?"
    params = [session['username']]

    if q:
        query += " AND (purpose LIKE ? OR category LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])

    if start:
        query += " AND entry_date >= ?"
        params.append(start)

    if ttype:
        query += " AND transaction_type = ?"
        params.append(ttype)

    if amount:
        query += " AND amount = ?"
        params.append(amount)

    query += " ORDER BY entry_date DESC, id DESC"

    rows = db.execute(query, params).fetchall()

    return render_template(
        "transactions_all.html",
        rows=rows,
        q=q,
        start=start,
        ttype=ttype,
        amount=amount
    )

@app.route("/expense/export")
def export_expense():
    db = get_db()
    rows = db.execute("SELECT * FROM rojmel WHERE username=? ORDER BY entry_date DESC", (session['username'],)).fetchall()

    wb = Workbook()
    ws = wb.active
    ws.title = "Expenses"

    if rows:
        ws.append(rows[0].keys())
        for r in rows:
            ws.append(list(r))

    file_path = "expense.xlsx"
    wb.save(file_path)

    return send_file(file_path, as_attachment=True, download_name="expense.xlsx")

@app.route("/config/income", methods=["GET", "POST"])
@admin_required
def config_income():
    db = get_db()
    if request.method == "POST":
        name = request.form["name"]
        db.execute("INSERT OR IGNORE INTO income_categories (category) VALUES (?)", (name,))
        db.commit()
        flash("Income category added", "success")
    categories = db.execute("SELECT * FROM income_categories").fetchall()
    return render_template("config_income.html", categories=categories)

@app.route("/config/expense", methods=["GET", "POST"])
@admin_required
def config_expense():
    db = get_db()
    if request.method == "POST":
        name = request.form["name"]
        db.execute("INSERT OR IGNORE INTO expense_categories (category) VALUES (?)", (name,))
        db.commit()
        flash("Expense category added", "success")
    categories = db.execute("SELECT * FROM expense_categories").fetchall()
    return render_template("config_expense.html", categories=categories)

@app.route("/reports/daily")
def daily_report():
    start = request.args.get("start")
    end = request.args.get("end")

    query = "SELECT * FROM rojmel WHERE 1=1"
    params = []

    if start:
        query += " AND entry_date >= ?"
        params.append(start)
    if end:
        query += " AND entry_date <= ?"
        params.append(end)

    rows = get_db().execute(query, params).fetchall()
    return render_template("report_daily.html", rows=rows)

@app.route("/reports/rojmel")
def rojmel_report():
    db = get_db()
    rows = db.execute("SELECT * FROM rojmel ORDER BY entry_date DESC").fetchall()
    return render_template("report_rojmel.html", rows=rows)

@app.route("/reports/rojmel/pdf")
def rojmel_pdf():
    file = "rojmel.pdf"
    c = canvas.Canvas(file, pagesize=A4)
    y = 800

    db = get_db()
    rows = db.execute("SELECT entry_date, purpose, amount FROM rojmel").fetchall()

    for r in rows:
        c.drawString(40, y, f"{r['entry_date']} - {r['purpose']} - {r['amount']}")
        y -= 20
        if y < 50:
            c.showPage()
            y = 800

    c.save()
    return send_file(file, as_attachment=True)

@app.route("/backup")
@admin_required
def backup():
    if not session.get("otp_verified"):
        return redirect(url_for("otp_page"))

    key = Fernet.generate_key()
    fernet = Fernet(key)

    with open(DB, "rb") as f:
        encrypted = fernet.encrypt(f.read())

    backup_file = "database_backup.enc"
    key_file = "database_backup.key"

    with open(backup_file, "wb") as f:
        f.write(encrypted)

    with open(key_file, "wb") as f:
        f.write(key)

    flash("Backup created successfully. Download BOTH files!", "success")
    return redirect(url_for("backup_page"))

@app.route("/backup-page")
@admin_required
def backup_page():
    return render_template("backup.html")

@app.route("/backup/download")
@admin_required
def download_backup():
    return send_file("database_backup.enc", as_attachment=True)

@app.route("/backup/key")
@admin_required
def download_key():
    return send_file("database_backup.key", as_attachment=True)

@app.route("/restore", methods=["POST"])
@admin_required
def restore_backup():
    if not session.get("otp_verified"):
        return redirect(url_for("otp_page"))

    enc_file = request.files["backup_file"]
    key_file = request.files["key_file"]

    key = key_file.read()
    encrypted = enc_file.read()

    fernet = Fernet(key)
    decrypted = fernet.decrypt(encrypted)

    with open(DB, "wb") as f:
        f.write(decrypted)

    flash("Database restored successfully", "success")
    return redirect(url_for("dashboard"))

@app.route('/profile-settings')
def profile_settings():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (session['username'],)).fetchone()

    return render_template('profile_settings.html', 
                           title="Account Settings", 
                           user_details=user)

@app.route('/update_profile', methods=['POST'])
def update_profile():
    if 'username' not in session:
        return redirect(url_for('login'))

    old_username = session['username']
    
    new_username = request.form.get('new_username')
    fullname = request.form.get('fullname')
    phone = request.form.get('phone') 

    db = get_db()
    
    try:
        db.execute(
            """UPDATE users 
               SET username = ?, fullname = ?, phone = ? 
               WHERE username = ?""",
            (new_username, fullname, phone, old_username)
        )
        if new_username != old_username:
             db.execute("UPDATE rojmel SET username = ? WHERE username = ?", (new_username, old_username))
             db.execute("UPDATE transactions SET username = ? WHERE username = ?", (new_username, old_username))
             db.execute("UPDATE parties SET username = ? WHERE username = ?", (new_username, old_username))

        db.commit()

        session['username'] = new_username
        
        flash("Profile details updated successfully!", "success")

    except Exception as e:
        db.rollback()
        print("Error Update:", e)
        flash(f"Error updating profile: {e}", "danger")

    return redirect(url_for('profile_settings'))

# @app.route("/success", methods=['GET','POST'])
# def success():
#     return render_template("success.html")

@app.route("/fake")
def fake_data():
    return render_template("fake.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)