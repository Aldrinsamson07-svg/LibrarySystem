import os
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import math, pyotp
import uuid
import random
import base64
import time
import re
import smtplib
from decimal import Decimal
import ssl
import csv
import io
import zipfile
import shutil
from datetime import datetime, timedelta
from email.message import EmailMessage
from flask import send_file
from functools import wraps 
from flask import Flask, render_template, request, redirect, url_for, session, flash
import webbrowser
from threading import Timer
from flask import Flask, render_template, request, redirect, url_for, send_from_directory, jsonify, session, flash
from flask.cli import with_appcontext
import qrcode
from apscheduler.schedulers.background import BackgroundScheduler
import os
import base64
import uuid
from werkzeug.utils import secure_filename
from captcha.image import ImageCaptcha # <--- Add this
import random
import string
from flask import send_file, Response # Ensure these are imported
import requests # <--- Add this at the top
from email.message import EmailMessage
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
import pyotp
import qrcode
import io
import base64


import mimetypes
mimetypes.add_type('application/json', '.json')
mimetypes.add_type('application/octet-stream', '.bin')




import os
import math
import uuid
import random
import time
import re
import smtplib
# ... existing imports ...

# --- ADD THESE NEW IMPORTS ---
import pyotp
import qrcode
import io
import base64
# -----------------------------

from decimal import Decimal
# ... rest of your imports
# ---------------------------------------------------------
# DATABASE IMPORT
# Ensure you have a db.py file with a get_db_conn() function
# ---------------------------------------------------------
from db import get_db_conn


# ========================================================
# 🛡️ INTELLIGENT ANOMALY & POLICY ENFORCEMENT ENGINE
# ========================================================
from datetime import datetime, timedelta

def init_anomaly_db():
    """Automatically updates DB to support anomaly detection (Run once on startup)"""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Add 'is_flagged' column to students if missing
            try:
                cur.execute("SELECT is_flagged FROM students LIMIT 1")
            except:
                print("⚙️ Installing Policy Engine: Adding 'is_flagged' to students...")
                cur.execute("ALTER TABLE students ADD COLUMN is_flagged TINYINT(1) DEFAULT 0")
            
            # 2. Create 'anomaly_logs' table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS anomaly_logs (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    student_number VARCHAR(50),
                    action VARCHAR(100),
                    reason TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()
    finally:
        conn.close()

def enforce_policy(student_number, incoming_count=1):
    """
    CORE GATEKEEPER (STRICT MODE):
    1. Checks Flag Status.
    2. Counts 'Borrowed' AND 'Lost' records as active slots.
       (Lost books occupy a slot until resolved).
    """
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # --- CHECK 1: IS ALREADY FLAGGED? ---
            cur.execute("SELECT is_flagged FROM students WHERE student_number = %s", (student_number,))
            user = cur.fetchone()
            
            if not user: return False, "User not found."

            flag_status = user['is_flagged'] if isinstance(user, dict) else user[0]
            if flag_status == 1:
                return False, "ACCOUNT FLAGGED: Suspicious activity detected"

            # --- CHECK 2: COUNT ACTIVE SLOTS (BORROWED + LOST) ---
            # We count ANY transaction that is 'borrow' OR 'lost' 
            # AND is not yet closed (returned_date is empty).
            cur.execute("""
                SELECT COUNT(*) FROM transactions 
                WHERE student_number = %s 
                AND LOWER(action_type) IN ('borrow', 'lost') 
                AND (
                    returned_date IS NULL 
                    OR CAST(returned_date AS CHAR) LIKE '0000%%' 
                    OR CAST(returned_date AS CHAR) = ''
                )
            """, (student_number,))
            
            res = cur.fetchone()
            used_slots = res['COUNT(*)'] if isinstance(res, dict) else res[0]
            
            total_potential = used_slots + incoming_count
            print(f"🔍 DEBUG: User {student_number} | Used Slots (Borrow+Lost): {used_slots} | New: {incoming_count} | Total: {total_potential}")

            # --- CHECK 3: LIMIT ENFORCEMENT ---
            if total_potential > 2:
                # 1. Log the failure
                log_anomaly(student_number, "Limit Exceeded", f"Has {used_slots} active/lost items, tried {incoming_count}. Max is 2.")
                
                # 2. Check for spamming (Flag logic)
                detect_rapid_patterns(student_number)
                
                return False, f"⚠️ LIMIT REACHED: You have {used_slots} items (Borrowed or Lost). Limit is 2. Resolve lost items to borrow again."

            return True, "Allowed"

    except Exception as e:
        print(f"❌ SYSTEM ERROR in enforce_policy: {e}")
        return False, f"System Error: {str(e)}"
    finally:
        conn.close()

def log_anomaly(student_number, action, reason):
    """Logs suspicious activity for manual review"""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO anomaly_logs (student_number, action, reason, timestamp) VALUES (%s, %s, %s, NOW())", 
                        (student_number, action, reason))
            conn.commit() # ✅ Force Save
            print(f"📝 Logged Anomaly for {student_number}")
    except Exception as e:
        print(f"❌ LOGGING ERROR: {e}")
    finally:
        conn.close()

def detect_rapid_patterns(student_number):
    """
    LOGIC: If user generates 3 anomalies in < 60 seconds, FLAG the account.
    Returns True if flagged, False otherwise.
    """
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Get the last 3 logs for this student
            cur.execute("""
                SELECT timestamp FROM anomaly_logs 
                WHERE student_number = %s 
                ORDER BY id DESC LIMIT 3
            """, (student_number,))
            
            logs = cur.fetchall()
            
            # We need exactly 3 logs to compare time
            if len(logs) < 3:
                return False

            # 2. Extract timestamps (Handle Dictionary or Tuple)
            t_newest = logs[0]['timestamp'] if isinstance(logs[0], dict) else logs[0][0]
            t_oldest = logs[2]['timestamp'] if isinstance(logs[2], dict) else logs[2][0]
            
            # 3. Calculate Time Difference
            diff = t_newest - t_oldest
            seconds = diff.total_seconds()

            # 4. FLAG USER if fast enough
            if seconds < 60: 
                cur.execute("UPDATE students SET is_flagged = 1 WHERE student_number = %s", (student_number,))
                conn.commit() # ✅ FORCE SAVE
                
                # Log the flagging action itself
                log_anomaly(student_number, "SYSTEM AUTO-FLAG", f"Flagged for spamming transactions ({int(seconds)}s interval).")
                return True # <-- Tells enforce_policy that a flag just happened
            else:
                return False

    except Exception as e:
        print(f"DETECTION ERROR: {e}")
        return False
    finally:
        conn.close()

def enforce_policy(student_number, incoming_count=1):
    """
    CORE GATEKEEPER (STRICT MODE):
    1. Checks Flag Status.
    2. Counts 'Borrowed' AND 'Lost' records as active slots.
    """
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # --- CHECK 1: IS ALREADY FLAGGED? ---
            cur.execute("SELECT is_flagged FROM students WHERE student_number = %s", (student_number,))
            user = cur.fetchone()
            
            if not user: return False, "❌ User not found."

            flag_status = user['is_flagged'] if isinstance(user, dict) else user[0]
            if flag_status == 1:
                return False, "ACCOUNT FLAGGED: Suspicious activity detected."

            # --- CHECK 2: COUNT ACTIVE SLOTS (BORROWED + LOST) ---
            cur.execute("""
                SELECT COUNT(*) FROM transactions 
                WHERE student_number = %s 
                AND LOWER(action_type) IN ('borrow', 'lost') 
                AND (
                    returned_date IS NULL 
                    OR CAST(returned_date AS CHAR) LIKE '0000%%' 
                    OR CAST(returned_date AS CHAR) = ''
                )
            """, (student_number,))
            
            res = cur.fetchone()
            used_slots = res['COUNT(*)'] if isinstance(res, dict) else res[0]
            
            total_potential = used_slots + incoming_count

            # --- CHECK 3: LIMIT ENFORCEMENT & ANOMALY TRIGGER ---
            if total_potential > 2:
                # 1. Log the failure
                log_anomaly(student_number, "Limit Exceeded", f"Has {used_slots} active/lost items, tried {incoming_count}. Max is 2.")
                
                # 2. Check for spamming (Flag logic)
                just_flagged = detect_rapid_patterns(student_number)
                
                # 3. IF THEY WERE JUST FLAGGED, SHOW THE ERROR IMMEDIATELY
                if just_flagged:
                    return False, "ACCOUNT FLAGGED: Suspicious activity detected."
                
                return False, f"LIMIT REACHED: Limit is 2."

            return True, "Allowed"

    except Exception as e:
        print(f"❌ SYSTEM ERROR in enforce_policy: {e}")
        return False, f"System Error: {str(e)}"
    finally:
        conn.close()

#  Run DB Setup immediately
#init_anomaly_db()






# ========================================================
# CONFIGURATION
# ========================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static')
)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change_this_to_a_secure_random_string")
# ========================================================
# DISABLE BROWSER CACHING (Prevents Back Button Issues)
# ========================================================
# This tells your app exactly where to save the uploaded ID photos
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static', 'uploads')
@app.after_request
def add_header(response):
    # Forces the browser to not cache any page
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '-1'
    return response
# ========================================================
# SECURITY DECORATORS
# ========================================================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'role' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- NEW DECORATOR: Allow Admin OR Librarian ---
def staff_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'role' not in session:
            return redirect(url_for('login'))
        # Allow if role is admin OR librarian
        if session.get('role') not in ['admin', 'librarian']:
            return "Unauthorized", 403
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'role' not in session:
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            # Option: Redirect to student dashboard if they are a student trying to access admin
            if session.get('role') == 'student':
                return redirect(url_for('student_dashboard'))
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Email Configuration
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "isulibrary66@gmail.com"
SMTP_PASS = "jxlo titm azos xcez"  # App Password
MAIL_FROM = "Library <isulibrary66@gmail.com>"

# QR Code Folder
QR_FOLDER = os.path.join(app.static_folder, 'qrcodes')
os.makedirs(QR_FOLDER, exist_ok=True)

# Security & Validation
login_attempts = {}
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

# ========================================================
# HELPER FUNCTIONS (Email, OTP, Scheduler)
# ========================================================

def _send_email(to_addr: str, subject: str, html_body: str, text_body: str = None) -> bool:
    """Generic function to send emails using SMTP and App Password (Never Expires)"""
    if not EMAIL_RE.match(to_addr or ""):
        return False

    # System Generated Footer
    footer_html = """
    <br><br>
    <hr style="border: 0; border-top: 1px solid #eee;">
    <p style="font-size: 12px; color: #888; font-style: italic;">
        This is a system generated email. Do not reply.
    </p>
    """
    html_body += footer_html

    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = to_addr
    msg["Subject"] = subject
    
    if not text_body:
        text_body = "Please enable HTML to view this email."
    
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        # Send using the SMTP App Password (bypasses the token.json completely)
        ctx = ssl.create_default_context()
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as s:
            s.starttls(context=ctx)
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        return True
    except Exception as e:
        print(f"[Email Error] {e}")
        return False

def _send_email_with_attachment(to_addr, subject, body, attachment_bytes, filename):
    body += "\n\n---\nThis is a system generated email. Do not reply."
    
    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)

    # Attach ZIP
    msg.add_attachment(
        attachment_bytes,
        maintype='application',
        subtype='zip',
        filename=filename
    )

    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as s:
            s.starttls(context=ctx)
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        return True
    except Exception as e:
        print(f"[Email Error] {e}")
        return False

def send_otp(email):
    """Generates a 6-digit OTP, saves to session, and emails it."""
    otp = str(random.randint(100000, 999999))
    session['otp'] = otp
    session['otp_time'] = time.time()
    
    subject = "Your Library OTP Code"
    html_body = f"""
    <div style="font-family: sans-serif; padding: 20px; border: 1px solid #ddd; border-radius: 10px;">
        <h2>Login Verification</h2>
        <p>Your OTP code is: <b style="font-size: 24px; color: #ff7a1a;">{otp}</b></p>
        <p>This code expires in 3 minutes.</p>
    </div>
    """
    _send_email(email, subject, html_body, f"OTP: {otp}")

def check_and_email_due_soon():
    """
    Background Job: Finds books due in < 5 hours that haven't been notified yet.
    """
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                  t.tx_id,
                  t.student_number,
                  s.student_name,
                  s.contact AS email_like,
                  t.accession_number,
                  b.title,
                  t.due_date
                FROM transactions t
                JOIN (
                    -- Get the latest transaction per book to ensure we notify the current borrower
                    SELECT accession_number, MAX(DATE) AS max_date
                    FROM transactions
                    GROUP BY accession_number
                ) last ON last.accession_number = t.accession_number AND last.max_date = t.DATE
                JOIN books b     ON b.accession_number = t.accession_number
                JOIN students s  ON s.student_number   = t.student_number
                LEFT JOIN due_soon_notifications dsn ON dsn.tx_id = t.tx_id
                WHERE b.STATUS = 'Borrowed'
                  AND t.action_type = 'borrow'
                  AND t.due_date IS NOT NULL
                  AND t.due_date BETWEEN NOW() AND DATE_ADD(NOW(), INTERVAL 5 HOUR)
                  AND dsn.tx_id IS NULL
            """)
            rows = cur.fetchall()

            sent_count = 0
            for r in rows:
                due_str = r["due_date"].strftime("%b %d, %Y %I:%M %p")
                subject = f"Reminder: '{r['title']}' is due soon"
                html = f"""
                    <p>Hi {r['student_name']},</p>
                    <p>The book <b>{r['title']}</b> (Accession: {r['accession_number']}) is due on <b style="color:red;">{due_str}</b>.</p>
                    <p>Please return it to avoid penalties.</p>
                """
                
                if _send_email(r["email_like"], subject, html):
                    # Log notification to DB so we don't send it again
                    cur.execute("""
                        INSERT IGNORE INTO due_soon_notifications (tx_id, student_number, accession_number)
                        VALUES (%s, %s, %s)
                    """, (r["tx_id"], r["student_number"], r["accession_number"]))
                    sent_count += 1
            
            if sent_count > 0:
                conn.commit()
                print(f"[Scheduler] Sent {sent_count} due-soon emails.")

    except Exception as e:
        print(f"[Scheduler Error] {e}")
    finally:
        try: conn.close()
        except: pass

# Initialize Scheduler
if os.environ.get("WERKZEUG_RUN_MAIN") == "true":
    sched = BackgroundScheduler(timezone="Asia/Manila")
    sched.add_job(check_and_email_due_soon, "interval", minutes=1, id="due_soon_email")
    sched.start()
    print("⏰ Scheduler started.")


@app.route('/captcha-image')
def captcha_image():
    image = ImageCaptcha(width=280, height=90)
    # Generate random 5 character string
    captcha_text = ''.join(random.choices(string.ascii_uppercase + string.digits, k=5))
    # Store in session to check later
    session['captcha_code'] = captcha_text
    
    # Generate image
    data = image.generate(captcha_text)
    return send_file(data, mimetype='image/png')

# ========================================================
# ROUTES: AUTHENTICATION
# ========================================================
@app.route('/')
def root():
    return redirect(url_for('login'))
# ==========================================
# 1. ADD THIS AT THE TOP OF APP.PY (Global Scope)
# ==========================================
# Dictionary to store login attempts
# Format: { 'IP_ADDRESS': {'attempts': 0, 'lockout_until': timestamp} }
login_attempts = {} 

@app.route('/login', methods=['GET', 'POST'])
def login():
    # 1. If already fully logged in, send to Dashboard
    if 'role' in session:
        return redirect(url_for('index') if session['role'] in ['admin', 'librarian'] else url_for('student_dashboard'))

    # ==========================================
    # 2. CLEAR TEMP DATA (THE FIX)
    # ==========================================
    session.pop('temp_user', None)
    session.pop('temp_student', None)
    session.pop('temp_role', None)
    session.pop('pending_totp_secret', None)
    session.pop('otp', None)

    user_ip = request.remote_addr
    current_time = time.time()
    

    # ==========================================
    # 3. CHECK EXISTING LOCKOUT
    # ==========================================
    if user_ip in login_attempts:
        user_data = login_attempts[user_ip]
        if user_data['lockout_until']:
            if current_time < user_data['lockout_until']:
                # PASS THE TIMESTAMP TO THE TEMPLATE
                return render_template('login.html', error="Too many failed attempts.", lockout_end=user_data['lockout_until'])
            else:
                # Lockout expired, reset
                login_attempts[user_ip] = {'attempts': 0, 'lockout_until': None}

    if request.method == 'POST':
        recaptcha_response = request.form.get('g-recaptcha-response')
        GOOGLE_SECRET_KEY = "6Leg5XIsAAAAAEE2l3CpacQOKF70GYmQETguXoHX" 

        if not recaptcha_response:
            return render_template('login.html', error="Please complete the CAPTCHA.")

        try:
            verify_response = requests.post(
                'https://www.google.com/recaptcha/api/siteverify',
                data={'secret': GOOGLE_SECRET_KEY, 'response': recaptcha_response}
            )
            if not verify_response.json().get('success'):
                return render_template('login.html', error="CAPTCHA failed.")
        except:
            return render_template('login.html', error="System Error: CAPTCHA.")

        # =================================================================
        # DATABASE AUTHENTICATION & SECURITY CHECK
        # =================================================================
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        conn = get_db_conn()
        try:
            with conn.cursor() as cur:
                # Check Admin/Librarian First
                cur.execute("SELECT * FROM librarians WHERE username=%s AND password=%s", (username, password))
                user = cur.fetchone()
                role = 'admin' if user and user.get('username') == 'admin' else 'librarian'

                # Check Student if not Admin
                if not user:
                    cur.execute("SELECT * FROM students WHERE student_number=%s AND password=%s", (username, password))
                    user = cur.fetchone()
                    role = 'student'
                if user:
                    # ========================================================
                    # ✅ ENFORCE INACTIVE STATUS (LIBRARIANS ONLY)
                    # ========================================================
                    if role == 'librarian':
                        # Check for both uppercase and lowercase 'status' just to be safe
                        if user.get('STATUS') == 'Inactive' or user.get('status') == 'Inactive':
                            return render_template('login.html', error="Account Disabled: Please contact the Head Administrator.")

                    # ========================================================
                    # ✅ ENFORCE BORROW LIMIT ON LOGIN (STUDENTS ONLY)
                    # ========================================================
                    if role == 'student':
                        stu_num = user.get('student_number')
                        # ... (the rest of your existing student code stays exactly the same) ...

                if user:
                    # ========================================================
                    # ✅ ENFORCE BORROW LIMIT ON LOGIN (STUDENTS ONLY)
                    # ========================================================
                    if role == 'student':
                        stu_num = user.get('student_number')
                        is_flagged = user.get('is_flagged', 0)
                        
                        # 1. Block if already manually flagged by Admin
                        if is_flagged == 1:
                            return render_template('login.html', error="Account Locked: Suspicious activity or limit reached. Please ask the Librarian.")

                        # 2. Count active unreturned books (borrow or lost)
                        cur.execute("""
                            SELECT COUNT(*) as active_count FROM transactions 
                            WHERE student_number = %s 
                            AND LOWER(action_type) IN ('borrow', 'lost') 
                            AND (returned_date IS NULL OR CAST(returned_date AS CHAR) LIKE '0000%%' OR CAST(returned_date AS CHAR) = '')
                        """, (stu_num,))
                        
                        count_res = cur.fetchone()
                        active_count = count_res.get('active_count', 0) if isinstance(count_res, dict) else count_res[0]

                        # 3. If they exceed the limit of 2, FLAG THEM and BLOCK LOGIN
                        if active_count > 2:
                            # Flag the account in the database
                            cur.execute("UPDATE students SET is_flagged = 1 WHERE student_number = %s", (stu_num,))
                            
                            # Add a record to the anomaly logs for the admin to see
                            cur.execute("""
                                INSERT INTO anomaly_logs (student_number, action, reason, timestamp) 
                                VALUES (%s, %s, %s, NOW())
                            """, (stu_num, "LOGIN BLOCKED", f"Attempted login with {active_count} unreturned items. Limit is 2."))
                            
                            conn.commit() # Save the flag immediately
                            
                            return render_template('login.html', error="Account Locked: You have exceeded the maximum borrowing limit. Please return your books to the Librarian.")
                    # ========================================================

                    # SUCCESS: Reset attempts
                    if user_ip in login_attempts: del login_attempts[user_ip]
                    
                    # Set Session
                    session['temp_role'] = role
                    if role == 'student':
                        session['temp_student'] = user
                        if user.get('contact'): send_otp(user['contact'])
                    else:
                        session['temp_user'] = user
                        if user.get('email'): send_otp(user['email'])
                    
                    return redirect(url_for('verify_otp'))

                else:
                    # FAILURE: Increment Counter
                    if user_ip not in login_attempts:
                        login_attempts[user_ip] = {'attempts': 0, 'lockout_until': None}
                    
                    login_attempts[user_ip]['attempts'] += 1
                    attempts = login_attempts[user_ip]['attempts']

                    if attempts >= 3:
                        # Set Lockout for 90 Seconds
                        lockout_time = time.time() + 90
                        login_attempts[user_ip]['lockout_until'] = lockout_time
                        return render_template('login.html', error="Too many failed attempts.", lockout_end=lockout_time)
                    
                    return render_template('login.html', error=f"Invalid credentials. ({3 - attempts} attempts remaining)")
        finally:
            conn.close()

    return render_template('login.html')




# --- LIBRARIAN MANAGEMENT (ADMIN ONLY) ---
@app.route('/librarians')
@admin_required
def librarians_list():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # ✅ UPDATED QUERY: Exclude the 'admin' user
            cur.execute("SELECT * FROM librarians WHERE username != 'admin' ORDER BY fullname")
            librarians = cur.fetchall()
        return render_template('librarians.html', librarians=librarians)
    finally:
        conn.close()

@app.route('/librarians/add', methods=['POST'])
@admin_required
def librarians_add():
    f = request.form
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Check duplicate username
            cur.execute("SELECT 1 FROM librarians WHERE username=%s", (f.get('username'),))
            if cur.fetchone():
                flash("Username already exists", "error")
                return redirect(url_for('librarians_list'))
            
            cur.execute("""
                INSERT INTO librarians (fullname, username, password, email)
                VALUES (%s, %s, %s, %s)
            """, (f.get('fullname'), f.get('username'), f.get('password'), f.get('email')))
            conn.commit()
        flash("Librarian account created.", "success")
        return redirect(url_for('librarians_list'))
    finally:
        conn.close()

@app.route('/librarians/delete/<int:id>', methods=['POST'])
@admin_required
def librarians_delete(id):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM librarians WHERE id=%s", (id,))
            conn.commit()
        flash("Librarian deleted.", "success")
        return redirect(url_for('librarians_list'))
    finally:
        conn.close()













# --- 2FA SETUP ROUTE ---
@app.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    # 1. Identify User Info based on Role
    if session['role'] == 'student':
        user_id = session['student']['student_number']
        user_email = session['student']['contact']
        table = 'students'
        col_id = 'student_number'
        redirect_url = 'student_dashboard'
    else:
        user_id = session['user']['id']
        user_email = session['user']['email']
        table = 'librarians'
        col_id = 'id'
        redirect_url = 'index'

    if request.method == 'POST':
        data = request.get_json()
        secret = session.get('new_totp_secret')
        entered_code = data.get('otp')

        if not secret or not entered_code:
            return jsonify({'status': 'error', 'message': 'Missing data'})

        # Verify Code
        if pyotp.TOTP(secret).verify(entered_code):
            conn = get_db_conn()
            try:
                with conn.cursor() as cur:
                    # ✅ FORCE UPDATE AND COMMIT
                    sql = f"UPDATE {table} SET totp_secret=%s WHERE {col_id}=%s"
                    cur.execute(sql, (secret, user_id))
                    conn.commit()
                
                # Update Session so we don't have to relogin to see changes
                if session['role'] == 'student':
                    session['student']['totp_secret'] = secret
                else:
                    session['user']['totp_secret'] = secret
                
                return jsonify({'status': 'success', 'redirect': url_for(redirect_url)})
            except Exception as e:
                print(f"DB Error: {e}")
                return jsonify({'status': 'error', 'message': 'Database error'})
            finally:
                conn.close()
        else:
            return jsonify({'status': 'error', 'message': 'Invalid Code'})

    # GET Request: Generate QR
    secret = pyotp.random_base32()
    session['new_totp_secret'] = secret
    
    issuer = f"ISU Library ({session['role'].title()})"
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=user_email, issuer_name=issuer)
    
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf)
    buf.seek(0)
    qr_b64 = base64.b64encode(buf.getvalue()).decode('utf-8')
    
    return render_template('setup_2fa.html', qr_code=qr_b64, secret=secret, email=user_email)



# --- MISSING ROUTE: Send Secret Key to Email (Pre-Login) ---
@app.route('/send-setup-email', methods=['POST'])
def send_setup_email():
    # 1. Check if user is in the verification stage (Temp Session)
    if 'temp_role' not in session:
        return jsonify({'success': False, 'message': 'Session expired. Please log in again.'})

    # 2. Identify User & Email from TEMP session
    role = session['temp_role']
    if role == 'student':
        user = session.get('temp_student', {})
        email = user.get('contact')
        name = user.get('student_name')
    else: # Admin/Librarian
        user = session.get('temp_user', {})
        email = user.get('email')
        name = user.get('fullname')

    if not email:
        return jsonify({'success': False, 'message': 'No email registered for this account.'})

    # 3. Generate Secret & Store in Session (Pending verification)
    secret = pyotp.random_base32()
    session['pending_totp_secret'] = secret

    # 4. Send Email
    subject = "Manual Authenticator Setup Key"
    body = f"""
    <div style="font-family: sans-serif; padding: 20px;">
        <h2>Your Setup Key</h2>
        <p>Hi {name},</p>
        <p>Use this key to set up your Authenticator App manually:</p>
        <h1 style="color: #ff7a1a; letter-spacing: 3px;">{secret}</h1>
        <p>Enter this key in your app, then enter the code it generates on the website.</p>
    </div>
    """
    
    if _send_email(email, subject, body, f"Key: {secret}"):
        return jsonify({'success': True})
    else:
        return jsonify({'success': False, 'message': 'Failed to send email.'})
    


@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    if 'temp_role' not in session:
        return redirect(url_for('login'))
    
    # Get temporary user data
    user_data = session.get('temp_user') or session.get('temp_student')
    
    # ✅ CHECK: Do they already have a secret in the DB/Session?
    has_secret = False
    if user_data and user_data.get('totp_secret'):
        has_secret = True

    if request.method == 'POST':
        entered_code = request.form.get('otp', '').strip()
        is_valid = False
        is_new_setup = False # Flag to know if we need to save to DB

        # 1. Check Existing Key (Normal Login)
        if has_secret:
            try:
                if pyotp.TOTP(user_data['totp_secret']).verify(entered_code):
                    is_valid = True
            except: pass
        
        # 2. Check Pending/New Key (If setting up via Email link)
        if not is_valid and 'pending_totp_secret' in session:
            try:
                if pyotp.TOTP(session['pending_totp_secret']).verify(entered_code):
                    is_valid = True
                    is_new_setup = True
            except: pass
        
        # 3. Check Email OTP (Backup)
        if not is_valid and 'otp' in session and entered_code == session['otp']:
            is_valid = True

        if is_valid:
            # If this was a NEW setup (via email link), save it now
            if is_new_setup:
                conn = get_db_conn()
                try:
                    new_sec = session.pop('pending_totp_secret')
                    with conn.cursor() as cur:
                        if session['temp_role'] == 'student':
                            cur.execute("UPDATE students SET totp_secret=%s WHERE student_number=%s", (new_sec, user_data['student_number']))
                        else:
                            cur.execute("UPDATE librarians SET totp_secret=%s WHERE id=%s", (new_sec, user_data['id']))
                        conn.commit() # ✅ FORCE COMMIT
                except Exception as e:
                    print(f"Save Error: {e}")
                finally:
                    conn.close()

            # Finalize Login
            session['role'] = session['temp_role']
            
            # Move temp data to permanent session
            if session['role'] in ['admin', 'librarian']:
                session['user'] = session.pop('temp_user')
                session.pop('temp_role', None)
                return redirect(url_for('index'))
            else:
                session['student'] = session.pop('temp_student')
                session.pop('temp_role', None)
                return redirect(url_for('student_dashboard'))
        else:
            return render_template('verify_otp.html', error="Invalid Code", has_secret=has_secret)
            
    return render_template('verify_otp.html', has_secret=has_secret)

# app.py

@app.route('/resend-otp', methods=['POST'])
def resend_otp():
    if 'temp_role' not in session:
        # If the temporary session is gone, force relogin
        return redirect(url_for('login'))
        
    temp_role = session['temp_role']
    email_to_resend = None

    if temp_role == 'admin':
        # Admin email is stored in SMTP_USER config
        email_to_resend = SMTP_USER
    
    elif temp_role == 'librarian':
        # Get email from the stored librarian dictionary in temp_user
        if session.get('temp_user') and 'email' in session['temp_user']:
            email_to_resend = session['temp_user']['email']
    
    elif temp_role == 'student':
        # Get contact (email) from the stored student dictionary in temp_student
        if session.get('temp_student') and 'contact' in session['temp_student']:
            email_to_resend = session['temp_student']['contact']

    if email_to_resend:
        send_otp(email_to_resend)
        # Return success message to stay on the verification page
        return render_template('verify_otp.html', message="New OTP has been resent.")
    
    # Fallback error if the required email field was missing
    return render_template('verify_otp.html', error="Could not resend OTP. Please try logging in again.")

@app.route('/logout')
def logout():
    # Clear all session keys
    session.clear()
    
    # Optional: If you want to be extra safe, pop specific keys individually
    # session.pop('user', None)
    # session.pop('student', None)
    # session.pop('role', None)
    
    return redirect(url_for('login'))

# ========================================================
# ROUTES: BACKUP SYSTEM
# ========================================================

@app.route('/backup')

def backup_page():
    if session.get('role') != 'admin': return redirect(url_for('login'))
    stats = {'students': 0, 'books': 0, 'transactions': 0, 'payments': 0, 'qrcodes': 0}
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) as c FROM students"); stats['students'] = cur.fetchone()['c']
            cur.execute("SELECT COUNT(*) as c FROM books"); stats['books'] = cur.fetchone()['c']
            cur.execute("SELECT COUNT(*) as c FROM transactions"); stats['transactions'] = cur.fetchone()['c']
            cur.execute("SELECT COUNT(*) as c FROM payments"); stats['payments'] = cur.fetchone()['c']
        if os.path.exists(QR_FOLDER):
            stats['qrcodes'] = len([name for name in os.listdir(QR_FOLDER) if name.endswith('.png')])
        return render_template('backup.html', stats=stats)
    except Exception as e:
        return f"<h1>Error loading backup</h1><p>{e}</p>"
    finally: conn.close()

def generate_full_backup_zip():
    conn = get_db_conn()
    mem_file = io.BytesIO()
    
    try:
        with zipfile.ZipFile(mem_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            with conn.cursor() as cur:
                conn.commit() # FORCE REFRESH
                # ✅ INCLUDED 'lost_book_resolutions' in backup list
                for table in ['students', 'books', 'transactions', 'payments', 'lost_book_resolutions']:
                    if table == 'transactions':
                        # Export relevant columns including is_penalty_paid
                        cur.execute("""
                            SELECT tx_id, student_number, accession_number, call_number, 
                                   action_type, date, due_date, returned_date, is_penalty_paid 
                            FROM transactions
                        """)
                    else:
                        cur.execute(f"SELECT * FROM {table}")
                    
                    rows = cur.fetchall()
                    si = io.StringIO()
                    if rows:
                        writer = csv.DictWriter(si, fieldnames=rows[0].keys())
                        writer.writeheader()
                        writer.writerows(rows)
                    zf.writestr(f"{table}.csv", si.getvalue())
            
            # Add QR Codes
            if os.path.exists(QR_FOLDER):
                for root, dirs, files in os.walk(QR_FOLDER):
                    for file in files:
                        file_path = os.path.join(root, file)
                        zf.write(file_path, arcname=os.path.join('qrcodes', file))
            
            zf.writestr('README.txt', f"Backup generated on {datetime.now()}")
    finally:
        conn.close()
    
    mem_file.seek(0)
    return mem_file

@app.route('/backup/download')
def download_backup():
    if session.get('role') != 'admin': return "Unauthorized", 403
    type_arg = request.args.get('type', 'all')
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    if type_arg == 'all':
        mem = generate_full_backup_zip()
        return send_file(mem, download_name=f"library_full_backup_{timestamp}.zip", as_attachment=True, mimetype='application/zip')
    
    # Single CSV Export Logic
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            conn.commit() # Force refresh
            if type_arg == 'transactions':
                cur.execute("""
                    SELECT tx_id, student_number, accession_number, call_number, 
                           action_type, date, due_date, returned_date, is_penalty_paid 
                    FROM transactions
                """)
            # ✅ FIX: Added 'lost_book_resolutions' support
            elif type_arg in ['students', 'books', 'payments', 'lost_book_resolutions']:
                cur.execute(f"SELECT * FROM {type_arg}")
            else:
                return "Invalid table", 400

            rows = cur.fetchall()
            si = io.StringIO()
            if rows:
                writer = csv.DictWriter(si, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
            
            mem = io.BytesIO()
            mem.write(si.getvalue().encode('utf-8'))
            mem.seek(0)
            
            return send_file(
                mem, 
                download_name=f"{type_arg}_backup_{timestamp}.csv", 
                as_attachment=True, 
                mimetype='text/csv'
            )
    finally:
        conn.close()

@app.route('/backup/email', methods=['POST'])
def email_backup():
    if session.get('role') != 'admin': return "Unauthorized", 403
    
    try:
        mem = generate_full_backup_zip()
        fname = f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
        
        if _send_email_with_attachment(
            to_addr=SMTP_USER, 
            subject="System Backup (Library)",
            body=f"Attached is the full system backup generated at {datetime.now()}.",
            attachment_bytes=mem.getvalue(),
            filename=fname
        ):
            flash("Backup emailed successfully!", "success")
        else: flash("Failed to send email.", "error")
    except Exception as e:
        flash(f"Error generating/sending backup: {e}", "error")
        
    return redirect(url_for('backup_page'))

@app.route('/backup/restore', methods=['POST'])
def restore_backup():
    if session.get('role') != 'admin': return "Unauthorized", 403
    
    if 'backup_file' not in request.files:
        flash("No file selected", "error")
        return redirect(url_for('backup_page'))
        
    file = request.files['backup_file']
    if not file.filename.endswith('.zip'):
        flash("Please upload a .zip file", "error")
        return redirect(url_for('backup_page'))

    conn = get_db_conn()
    try:
        # 1. Open Zip
        with zipfile.ZipFile(file, 'r') as zf:
            file_list = zf.namelist()
            
            # 2. Database Restore (WIPE & LOAD)
            with conn.cursor() as cur:
                # Disable FK checks to allow truncate
                cur.execute("SET FOREIGN_KEY_CHECKS = 0")
                
                # ✅ FIX: Added 'lost_book_resolutions' to restore list
                tables = ['students', 'books', 'transactions', 'payments', 'lost_book_resolutions']
                
                for table in tables:
                    csv_name = f"{table}.csv"
                    if csv_name in file_list:
                        # TRUNCATE current table
                        cur.execute(f"TRUNCATE TABLE {table}")
                        
                        # READ CSV from zip
                        with zf.open(csv_name) as f:
                            csv_text = io.TextIOWrapper(f, encoding='utf-8')
                            reader = csv.DictReader(csv_text)
                            
                            # Insert Rows
                            for row in reader:
                                cols = ', '.join(row.keys())
                                # Handle NULLs for empty strings
                                vals = [None if v == '' else v for v in row.values()]
                                placeholders = ', '.join(['%s'] * len(vals))
                                sql = f"INSERT INTO {table} ({cols}) VALUES ({placeholders})"
                                cur.execute(sql, vals)
                
                cur.execute("SET FOREIGN_KEY_CHECKS = 1")
                conn.commit()

            # 3. Restore QR Codes
            count_imgs = 0
            for member in file_list:
                if member.startswith('qrcodes/') and member.endswith('.png'):
                    img_data = zf.read(member)
                    fname = os.path.basename(member)
                    if fname:
                        with open(os.path.join(QR_FOLDER, fname), 'wb') as f_out:
                            f_out.write(img_data)
                        count_imgs += 1

        flash(f"System Restored! Database refreshed and {count_imgs} QR codes recovered.", "success")
        
    except Exception as e:
        print(e)
        flash(f"Critical Error during restore: {str(e)}", "error")
        
    finally:
        conn.close()
        
    return redirect(url_for('backup_page'))

# ========================================================
# ROUTES: Database
# ========================================================
# ========================================================
# DATABASE VIEWER & EDITOR (ADMIN ONLY)
# ========================================================
@app.route('/admin/database')
@admin_required
def database_viewer():
    # 1. Define Views with metadata for Editing
    # We add 'real_table' and 'pk' (Primary Key column) so the updater knows what to target.
    views = {
        # --- Borrower Categories ---

        'anomaly_logs': { 
            'label': '🚩 Flagged Users', 
            # We MUST select 'id' so the system knows which row to update
            'sql': "SELECT id, student_number, student_name, user_type, contact, is_flagged FROM students WHERE is_flagged = 1", 
            'real_table': 'students', 
            'pk': 'id' 
        },

        # ... (rest of your views) ...
        # --- Borrower Categories ---
        'students_view': { 
            'label': '🎓 Students', 
            'sql': "SELECT * FROM students WHERE user_type='Student'",
            'real_table': 'students', 
            'pk': 'id' 
        },
        'faculty_view':  { 
            'label': '💼 Faculty',  
            # ✅ ADDED: is_flagged
            'sql': "SELECT id, student_number, student_name, department, contact, user_type, status, is_flagged FROM students WHERE user_type='Faculty'",
            'real_table': 'students', 
            'pk': 'id'
        },
        'staff_view':    { 
            'label': '🛠️ Staff',    
            # ✅ ADDED: is_flagged
            'sql': "SELECT id, student_number, student_name, contact, user_type, status, is_flagged FROM students WHERE user_type='Staff'",
            'real_table': 'students', 
            'pk': 'id'
        },
        
        # --- Admin/Librarian Categories ---
        'admins_view':     { 
            'label': '⚡ Admins',     
            'sql': "SELECT * FROM librarians WHERE username = 'admin'",
            'real_table': 'librarians',
            'pk': 'id'
        },
        'librarians_view': { 
            'label': '📖 Librarians', 
            'sql': "SELECT * FROM librarians WHERE username != 'admin'",
            'real_table': 'librarians',
            'pk': 'id'
        },

        # --- Standard Tables ---
        'books': { 
            'label': '📚 Books',        
            'sql': "SELECT * FROM books",
            'real_table': 'books',
            'pk': 'accession_number' 
        },
        'transactions': { 
            'label': '⚡ Transactions', 
            'sql': "SELECT * FROM transactions",
            'real_table': 'transactions',
            'pk': 'id'
        },
        'payments': { 
            'label': '💰 Payments',     
            'sql': "SELECT * FROM payments",
            'real_table': 'payments',
            'pk': 'payment_id'
        },
        'lost_res': { 
            'label': '⚠️ Lost Res.',    
            'sql': "SELECT * FROM lost_book_resolutions",
            'real_table': 'lost_book_resolutions',
            'pk': 'id'
        },
        'notifications': { 
            'label': '🔔 Notif. Log',   
            'sql': "SELECT * FROM due_soon_notifications",
            'real_table': 'due_soon_notifications',
            'pk': 'tx_id'
        },
        
        # --- Fallback ---
        'all_students': { 
            'label': '👥 All Borrowers', 
            'sql': "SELECT * FROM students",
            'real_table': 'students',
            'pk': 'id'
        } 
    }

    current_key = request.args.get('table', 'students_view')
    if current_key not in views:
        current_key = 'students_view'

    selected_view = views[current_key]
    
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(selected_view['sql'])
            rows = cur.fetchall()
            
            columns = []
            data = []
            
            if rows:
                first_row = rows[0]
                if isinstance(first_row, dict):
                    columns = list(first_row.keys())
                    data = rows
                else:
                    columns = [desc[0] for desc in cur.description]
                    for row in rows:
                        data.append(dict(zip(columns, row)))
            elif cur.description:
                 columns = [desc[0] for desc in cur.description]

            return render_template(
                'database_viewer.html',
                views=views,
                current_key=current_key,
                columns=columns,
                rows=data,
                # Pass editing metadata to frontend
                real_table=selected_view['real_table'],
                pk_col=selected_view['pk']
            )
    except Exception as e:
        return f"Database Error: {e}", 500
    finally:
        conn.close()

# ✅ NEW ROUTE: HANDLE INLINE EDITS
@app.route('/admin/database/update', methods=['POST'])
@admin_required
def database_update():
    data = request.get_json()
    
    table = data.get('table')
    pk_col = data.get('pk_col')
    pk_val = data.get('pk_val')
    column = data.get('column')
    value = data.get('value')

    # Security Whitelist (Prevent updating sensitive tables if any)
    allowed_tables = ['students', 'books', 'transactions', 'payments', 'librarians', 'lost_book_resolutions', 'due_soon_notifications']
    if table not in allowed_tables:
        return jsonify({'success': False, 'message': 'Table not allowed'}), 403

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Construct Safe Update Query
            # Note: We trust column names from the frontend because they originated from our own schema in database_viewer
            sql = f"UPDATE {table} SET {column} = %s WHERE {pk_col} = %s"
            cur.execute(sql, (value, pk_val))
            conn.commit()
            
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        conn.close()

# ========================================================
# ROUTES: ADMIN DASHBOARD & METRICS
# ========================================================
@app.route('/index')
  # <--- PROTECTS THE ROUTE
@login_required
def index():
    return render_template('index.html')

@app.route('/api/metrics')
def api_metrics():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Existing counts
            cur.execute("SELECT COUNT(*) AS c FROM students WHERE status = 'Active'")
            students = cur.fetchone()["c"]
            
            cur.execute("SELECT COUNT(*) AS c FROM books")
            books = cur.fetchone()["c"]
            
            cur.execute("SELECT COUNT(*) AS c FROM books WHERE status='Borrowed'")
            borrowed = cur.fetchone()["c"]
            
            cur.execute("SELECT COUNT(*) AS c FROM books WHERE status='Lost'")
            lost = cur.fetchone()["c"]

            # ✅ NEW: Get Borrower Type Breakdown (Active users only)
            cur.execute("SELECT user_type, COUNT(*) as c FROM students WHERE status='Active' GROUP BY user_type")
            breakdown_rows = cur.fetchall()
            
            # Initialize dictionary to ensure all keys exist even if count is 0
            borrower_types = {'Student': 0, 'Faculty': 0, 'Staff': 0}
            
            for row in breakdown_rows:
                # Handle different fetchall formats (dict vs tuple based on db driver config)
                u_type = row['user_type'] if isinstance(row, dict) else row[0]
                count = row['c'] if isinstance(row, dict) else row[1]
                
                if u_type in borrower_types:
                    borrower_types[u_type] = count
            
            # Calculate overdue
            cur.execute("""
                SELECT COUNT(*) AS c
                FROM transactions t
                JOIN (
                    SELECT accession_number, MAX(date) AS maxd
                    FROM transactions
                    GROUP BY accession_number
                ) last ON last.accession_number = t.accession_number AND last.maxd = t.date
                WHERE t.action_type='borrow'
                  AND t.due_date < NOW()
                  AND t.returned_date IS NULL
            """)
            overdue = cur.fetchone()["c"]

            # ========================================================
            # ✅ FIX: Get the count of Flagged Users
            # ========================================================
            cur.execute("SELECT COUNT(*) AS c FROM students WHERE is_flagged = 1")
            flagged = cur.fetchone()["c"]

        # ✅ Add flagged to the response dictionary
        return jsonify(dict(
            students=students, 
            books=books, 
            borrowed=borrowed, 
            lost=lost, 
            overdue=overdue,
            borrower_types=borrower_types,
            flagged=flagged  # <--- Added this variable so JS can read it
        ))
    finally:
        conn.close()

# ========================================================
# ROUTES: BOOKS MANAGEMENT
# ========================================================
@app.route('/books/delete/<accession_number>', methods=['POST'])
@staff_required
def books_delete(accession_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Optional: Check if book is currently borrowed before deleting?
            # For now, we force delete as requested.
            
            # 1. Delete related transactions first (Foreign Key Constraint)
            cur.execute("DELETE FROM transactions WHERE accession_number=%s", (accession_number,))
            
            # 2. Delete the book
            cur.execute("DELETE FROM books WHERE accession_number=%s", (accession_number,))
            
            conn.commit()
            flash(f"Book {accession_number} deleted successfully.", "success")
    except Exception as e:
        flash(f"Error deleting book: {str(e)}", "error")
    finally:
        conn.close()
        
    return redirect(url_for('books_list'))

@app.route('/books', methods=['GET'])
@staff_required 
def books_list():
    search = request.args.get('search', '').strip()
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            base_query = "SELECT accession_number, title, author, publisher, call_number, `YEAR` as year, `STATUS` as status FROM books"
            if search:
                query = base_query + " WHERE accession_number LIKE %s OR title LIKE %s ORDER BY title"
                cur.execute(query, (f"%{search}%", f"%{search}%"))
            else:
                cur.execute(base_query + " ORDER BY title")
            books = cur.fetchall()
        return render_template('books.html', books=books, search=search)
    finally:
        conn.close()

# --- ADD BOOK ROUTE ---
@app.route('/books/add', methods=['POST'])
@staff_required
def books_add():
    # Detect if data came as JSON (from fetch) or Form (from standard submit)
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form

    acc_num = data.get('accession_number')
    title = data.get('title')
    
    if not acc_num or not title:
        return jsonify({'error': 'Title and Accession Number are required'}), 400

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Check Duplicate
            cur.execute("SELECT 1 FROM books WHERE accession_number=%s", (acc_num,))
            if cur.fetchone():
                return jsonify({'error': f'Accession Number {acc_num} already exists.'}), 400

            # Insert
            cur.execute("""
                INSERT INTO books (accession_number, title, author, publisher, year, call_number, status)
                VALUES (%s, %s, %s, %s, %s, %s, 'Available')
            """, (
                acc_num, 
                title, 
                data.get('author'), 
                data.get('publisher'), 
                data.get('year'), 
                data.get('call_number')
            ))
            conn.commit()
            return jsonify({'success': True, 'message': 'Book added successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

# --- IMPORT BOOKS ROUTE ---
# --- IMPORT BOOKS ROUTE ---
@app.route('/books/import', methods=['POST'])
@staff_required
def books_import():
    if 'csv_file' not in request.files:
        flash("No file uploaded", "error")
        return redirect(url_for('books_list'))
    
    file = request.files['csv_file']
    if file.filename == '':
        flash("No file selected", "error")
        return redirect(url_for('books_list'))

    if file:
        try:
            # Parse CSV
            stream = io.StringIO(file.stream.read().decode("UTF8"), newline=None)
            csv_input = csv.reader(stream)
            
            # Optional: Skip header if your CSV has one
            # next(csv_input) 

            conn = get_db_conn()
            count = 0
            books_to_insert = [] # <-- Create the empty box

            with conn.cursor() as cur:
                for row in csv_input:
                    # Ensure row has enough columns (Title, Author, Publisher, Year, CallNum, Accession)
                    if len(row) < 6: continue 
                    
                    # Pack the data into a tuple and add it to the box
                    books_to_insert.append((
                        row[0].strip(), # title
                        row[1].strip(), # author
                        row[2].strip(), # publisher
                        row[3].strip(), # year
                        row[4].strip(), # call_number
                        row[5].strip(), # accession_number
                        'Available'     # status
                    ))
                    count += 1

                # Send the entire box to Aiven in ONE single trip using INSERT IGNORE
                # INSERT IGNORE automatically skips any row that has a duplicate accession_number
                sql_query = """
                    INSERT IGNORE INTO books 
                    (title, author, publisher, year, call_number, accession_number, status) 
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """
                
                if books_to_insert:
                    cur.executemany(sql_query, books_to_insert)
                    conn.commit()
            
            # Note: Because we used INSERT IGNORE, the database will silently skip duplicates.
            # The 'count' here is the total attempted, not necessarily the total newly added.
            flash(f"Successfully processed {count} books. Duplicates were ignored.", "success")
            
        except Exception as e:
            flash(f"Error processing file: {str(e)}", "error")
        finally:
            if 'conn' in locals() and conn.open: conn.close()
            
    return redirect(url_for('books_list'))

# --- EDIT BOOK ROUTE ---
@app.route('/books/edit/<accession_number>', methods=['POST'])
@staff_required
def books_edit(accession_number):
    conn = get_db_conn()
    try:
        # Support both JSON (fetch) and Form Data
        if request.is_json:
            data = request.get_json()
        else:
            data = request.form

        with conn.cursor() as cur:
            # Update query
            cur.execute("""
                UPDATE books 
                SET title=%s, author=%s, publisher=%s, year=%s, call_number=%s, status=%s 
                WHERE accession_number=%s
            """, (
                data.get('title'),
                data.get('author'),
                data.get('publisher'),
                data.get('year'),
                data.get('call_number'),
                data.get('status', 'Available'), # Default to current status if missing
                accession_number
            ))
            conn.commit()
            
        return jsonify({'success': True})
    except Exception as e:
        print(f"Edit Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/api/books')
def api_books_json():
    """API for the Transaction Page Book Search"""
    limit = int(request.args.get('limit', 500))
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT accession_number, title, author, publisher, YEAR as year, call_number, STATUS as status FROM books ORDER BY title LIMIT %s", (limit,))
            return jsonify({"rows": cur.fetchall()})
    finally:
        conn.close()


#PLUGGED
@app.route('/plugged', methods=['GET'])
@staff_required
def plugged_users():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Fetch flagged users and get their latest anomaly reason
            cur.execute("""
                SELECT s.student_number, s.student_name, s.user_type, s.contact,
                       (SELECT reason FROM anomaly_logs a 
                        WHERE a.student_number = s.student_number 
                        ORDER BY timestamp DESC LIMIT 1) as latest_reason,
                       (SELECT DATE_FORMAT(timestamp, '%b %d, %Y %h:%i %p') FROM anomaly_logs a 
                        WHERE a.student_number = s.student_number 
                        ORDER BY timestamp DESC LIMIT 1) as flag_time
                FROM students s
                WHERE s.is_flagged = 1
            """)
            flagged_students = cur.fetchall()
            
            # Ensure it's a list of dicts for the frontend
            students = []
            if flagged_students:
                columns = [col[0] for col in cur.description]
                for row in flagged_students:
                    if isinstance(row, dict):
                        students.append(row)
                    else:
                        students.append(dict(zip(columns, row)))

        return render_template('plugged.html', students=students)
    finally:
        conn.close()

# ✅ OPTION 1: EXACT REPLACEMENT (Marks as Available, closes transaction)
@app.route('/books/resolve_lost/<accession_number>', methods=['POST'])
@staff_required
def books_resolve_lost(accession_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT title, status FROM books WHERE accession_number=%s", (accession_number,))
            book = cur.fetchone()
            if not book or book['status'] != 'Lost': 
                return jsonify({'success': False, 'message': 'Book not Lost.'}), 400
            
            # Close original lost transaction
            cur.execute("UPDATE transactions SET returned_date=NOW() WHERE accession_number=%s AND returned_date IS NULL", (accession_number,))
            cur.execute("SELECT t.student_number, s.student_name, s.contact, t.tx_id FROM transactions t JOIN students s ON t.student_number=s.student_number WHERE t.accession_number=%s AND t.action_type='lost' ORDER BY t.date DESC LIMIT 1", (accession_number,))
            tx_info = cur.fetchone()
            
            # Make Available
            cur.execute("UPDATE books SET status='Available' WHERE accession_number=%s", (accession_number,))
            cur.execute("INSERT INTO transactions (tx_id, student_number, accession_number, action_type, date, returned_date, note, is_penalty_paid) VALUES (%s,%s,%s,'return',NOW(),NOW(),%s,1)",
                        (str(uuid.uuid4())[:12], (tx_info['student_number'] if tx_info else 'ADMIN'), accession_number, "Replacement Received (Resolved Lost Book)"))
            
            if tx_info: cur.execute("UPDATE lost_book_resolutions SET status='resolved' WHERE tx_id=%s", (tx_info['tx_id'],))
            conn.commit()
            
            if tx_info and tx_info['contact']:
                subject = "Lost Book Resolved"
                body = f"""<div style="padding:20px; border:1px solid #10b981; border-radius:8px; font-family:sans-serif;">
                            <h2 style="color:#10b981;">Book Replacement Accepted</h2>
                            <p>Hi {tx_info['student_name']},</p>
                            <p>We have received the replacement for <b>{book['title']}</b> (Acc: {accession_number}) received. Record cleared.</p>
                         </div>"""
                _send_email(tx_info['contact'], subject, body)

            # FIX: Return JSON success instead of a redirect
            flash("Book Resolved & Available", "success")
            return jsonify({'success': True, 'message': 'resolved'}), 200 
    except Exception as e: 
        print(f"Error resolving lost book: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally: conn.close()

# ✅ OPTION 2: SIMILAR REPLACEMENT (DELETES OLD BOOK, CLOSES RECORD)
@app.route('/books/resolve_delete/<accession_number>', methods=['POST'])
def books_resolve_delete(accession_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Get Book Info
            cur.execute("SELECT title, status FROM books WHERE accession_number=%s", (accession_number,))
            book = cur.fetchone()
            if not book or book['status'] != 'Lost':
                return jsonify({'success': False, 'message': 'Book not found or not lost.'})

            # 2. Close the Open "Lost" Transaction (So it leaves student dashboard)
            cur.execute("UPDATE transactions SET returned_date=NOW() WHERE accession_number=%s AND returned_date IS NULL", (accession_number,))

            # 3. Get Details for Logging
            cur.execute("SELECT t.student_number, s.student_name, s.contact, t.tx_id FROM transactions t JOIN students s ON t.student_number=s.student_number WHERE t.accession_number=%s AND t.action_type='lost' ORDER BY t.date DESC LIMIT 1", (accession_number,))
            tx_info = cur.fetchone()

            # 4. Log "Return" Transaction so history shows it was resolved
            # Note: We use the title in the note since the book row will be deleted
            note = f"Resolved (Book Deleted) - Original: {book['title']}"
            cur.execute("INSERT INTO transactions (tx_id, student_number, accession_number, action_type, date, returned_date, note, is_penalty_paid) VALUES (%s,%s,%s,'return',NOW(),NOW(),%s,1)",
                        (str(uuid.uuid4())[:12], tx_info['student_number'], accession_number, note))

            if tx_info: cur.execute("UPDATE lost_book_resolutions SET status='resolved' WHERE tx_id=%s", (tx_info['tx_id'],))

            # 5. DELETE THE BOOK
            cur.execute("SET FOREIGN_KEY_CHECKS=0")
            cur.execute("DELETE FROM books WHERE accession_number=%s", (accession_number,))
            cur.execute("SET FOREIGN_KEY_CHECKS=1")

            conn.commit()

            # 6. Email Student
            if tx_info and tx_info['contact']:
                body = f"""<p>Hi {tx_info['student_name']}, replacement for <b>{book['title']}</b> (Acc: {accession_number}) received. Record cleared.</p>"""
                _send_email(tx_info['contact'], "Lost Book Resolved", body)

        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})
    finally: conn.close()

# ========================================================
# ROUTES: STUDENTS MANAGEMENT
# ========================================================
@app.route('/students/delete/<student_number>', methods=['POST'])
def students_delete(student_number):
    if session.get('role') != 'admin': return "Unauthorized", 403
    
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM students WHERE student_number=%s", (student_number,))
            conn.commit()
        
        flash("Student and their history deleted successfully.", "success")
        return redirect(url_for('students_list'))
    finally:
        conn.close()

@app.route('/students', methods=['GET'])
@staff_required
def students_list():
    search = request.args.get('search', '').strip()
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            if search:
                # We fetch all columns
                cur.execute("SELECT * FROM students WHERE student_number LIKE %s ORDER BY student_name", (f"%{search}%",))
            else:
                cur.execute("SELECT * FROM students ORDER BY student_name")
            
            rows = cur.fetchall()
            
            students = []
            if rows:
                # --- THE FIX IS HERE ---
                # 1. Get column names and force them to LOWERCASE (STATUS -> status)
                columns = [col[0].lower() for col in cur.description]
                
                for row in rows:
                    # 2. Convert Tuple to Dictionary using lowercase keys
                    if isinstance(row, dict):
                        # If your DB driver already returns dicts, assume keys are correct or lowercase them manually
                        students.append({k.lower(): v for k, v in row.items()})
                    else:
                        # Zip the lowercase columns with the row data
                        students.append(dict(zip(columns, row)))
            
        return render_template('student_add.html', students=students, search=search)
    finally:
        conn.close()

# --- ADD USER (Auto-ID for Faculty/Staff + Email) ---
# --- ADD USER (Auto-ID for Faculty/Staff + Email) ---
# --- ADD USER (Auto-ID for Faculty/Staff + Email) ---
@app.route('/students/add', methods=['POST'])
@staff_required
def students_add():
    f = request.form
    user_type = f.get('user_type', 'Student')
    email_addr = f.get('contact', '').strip() # Get email
    
    # =======================================================
    # ✅ NEW: IMAGE PROCESSING (Webcam or File Upload)
    # =======================================================
    filename = 'default_avatar.png'
    webcam_data = request.form.get('webcam_photo')
    uploaded_file = request.files.get('upload_photo')

    try:
        # 1. Did they use the webcam?
        if webcam_data and len(webcam_data) > 0:
            header, encoded = webcam_data.split(",", 1)
            file_data = base64.b64decode(encoded)
            filename = f"{uuid.uuid4().hex}.png"
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            with open(save_path, "wb") as f_img:  # Save the image
                f_img.write(file_data)
                
        # 2. Or did they upload a file?
        elif uploaded_file and uploaded_file.filename:
            safe_name = secure_filename(uploaded_file.filename)
            filename = f"{uuid.uuid4().hex}_{safe_name}"
            uploaded_file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
    except Exception as e:
        print(f"Image save error: {e}")
    # =======================================================

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # CHECK DUPLICATE EMAIL
            if email_addr:
                cur.execute("SELECT 1 FROM students WHERE contact=%s", (email_addr,))
                if cur.fetchone():
                    return redirect(url_for('students_list', active_tab=user_type, duplicate_email='true'))

            # 1. ID GENERATION LOGIC
            if user_type == 'Student':
                stu_num = f.get('student_number', '').strip()
                if not re.match(r'^\d{2}-\d{4}$', stu_num):
                    flash("Invalid Student ID format. Use XX-XXXX", "error")
                    return redirect(url_for('students_list', active_tab=user_type))
                
                cur.execute("SELECT 1 FROM students WHERE student_number=%s", (stu_num,))
                if cur.fetchone():
                    flash(f"ID {stu_num} already exists.", "error")
                    return redirect(url_for('students_list', active_tab=user_type))
            else:
                # Faculty/Staff: Auto-Generate 00-XXXX
                cur.execute("SELECT student_number FROM students WHERE student_number LIKE '00-%' ORDER BY student_number DESC LIMIT 1")
                last_entry = cur.fetchone()
                
                if last_entry:
                    last_id_str = last_entry['student_number'] if isinstance(last_entry, dict) else last_entry[0]
                    try:
                        last_count = int(last_id_str.split('-')[1])
                        new_count = last_count + 1
                    except:
                        new_count = 1
                else:
                    new_count = 1
                
                stu_num = f"00-{new_count:04d}"

            # 2. PASSWORD GENERATION
            full_name = f.get('student_name', '').strip()
            first_name = full_name.split(' ')[0].lower() if full_name else 'user'
            last_four = stu_num[-4:]
            generated_password = f"{first_name}{last_four}"

            # 3. INSERT INTO DATABASE 
            # ✅ NEW: Notice 'profile_pic' and 'filename' are added here!
            cur.execute("""
                INSERT INTO students (student_number, student_name, course, department, contact, password, user_type, status, profile_pic)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'Active', %s)
            """, (stu_num, full_name, f.get('course'), f.get('department'), email_addr, generated_password, user_type, filename))
            
            conn.commit()

            # 4. GENERATE QR CODE
            img = qrcode.make(stu_num)
            img.save(os.path.join(QR_FOLDER, f"{stu_num}.png"))

            # 5. SEND EMAIL CREDENTIALS
            if email_addr:
                subject = f"Welcome to the Library - {user_type} Account"
                body = f"""
                <div style="font-family: sans-serif; padding: 20px; border: 1px solid #ddd; border-radius: 10px;">
                    <h2 style="color: #10b981;">Account Registered</h2>
                    <p>Hello <b>{full_name}</b>,</p>
                    <p>Your library account has been successfully created.</p>
                    <hr>
                    <p><b>User Type:</b> {user_type}</p>
                    <p><b>ID Number:</b> <span style="font-size: 1.2em; font-weight: bold;">{stu_num}</span></p>
                    <p><b>Password:</b> {generated_password}</p>
                    <hr>
                    <p>Please save these credentials.</p>
                </div>
                """
                _send_email(email_addr, subject, body, f"ID: {stu_num}, Pass: {generated_password}")

        return redirect(url_for('students_list', new_role=user_type, new_id=stu_num, new_name=full_name))

    finally:
        conn.close()

# --- TOGGLE ACTIVE/INACTIVE STATUS (ADMIN ONLY) ---
@app.route('/students/toggle_status/<student_number>', methods=['POST'])
@admin_required  # <--- CHANGED FROM @staff_required TO @admin_required
def students_toggle_status(student_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Toggle logic: If Active -> Inactive, If Inactive -> Active
            cur.execute("""
                UPDATE students 
                SET status = IF(status='Active', 'Inactive', 'Active') 
                WHERE student_number=%s
            """, (student_number,))
            conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/students/edit/<student_number>', methods=['POST'])
def edit_student(student_number):
    if session.get('role') != 'admin': return "Unauthorized", 403
    data = request.get_json()
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE students SET student_name=%s, course=%s, department=%s
                WHERE student_number=%s
            """, (data.get('student_name'), data.get('course'), data.get('department'), student_number))
            conn.commit()
        return jsonify({'success': True})
    finally:
        conn.close()

@app.route('/student/dashboard')
@login_required
def student_dashboard():
    # 1. If Student: Force them to view ONLY their own data
    if session['role'] == 'student':
        target_id = session['student']['student_number']
    # 2. If Admin: They shouldn't use this route directly without an ID, 
    #    but if they do, redirect them to home or handle error
    elif session['role'] == 'admin':
        return redirect(url_for('index'))
    
    return render_template_student_logic(target_id)

# Rename your existing route to handle both cases cleanly:
@app.route('/students/details/<student_number>')
@login_required
def student_details(student_number):
    # SECURITY CHECK:
    # If logged in as Student, ensure they are only viewing THEIR OWN number.
    if session['role'] == 'student' and session['student']['student_number'] != student_number:
        return "Unauthorized Access", 403

    return render_template_student_logic(student_number)

# Helper function to reuse the logic (Paste the body of your old function here)
# Helper function to reuse the logic
# Helper function to reuse the logic
# Helper function to reuse the logic
def render_template_student_logic(student_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. FETCH USER INFO
            cur.execute("SELECT * FROM students WHERE student_number=%s", (student_number,))
            student_raw = cur.fetchone()
            
            if not student_raw: return "User not found", 404
            
            if isinstance(student_raw, dict):
                student = student_raw 
            else:
                stu_cols = [d[0] for d in cur.description]
                student = dict(zip(stu_cols, student_raw))

            # 2. FETCH ALL TRANSACTIONS (History)
            cur.execute("""
                SELECT t.tx_id, t.accession_number, t.call_number, t.action_type, t.date, t.due_date, t.returned_date,
                       t.is_penalty_paid, t.note,
                       COALESCE(b.title, 'Unknown Book') as book_title
                FROM transactions t
                LEFT JOIN books b ON t.accession_number = b.accession_number
                WHERE t.student_number=%s
                ORDER BY t.date DESC
            """, (student_number,))
            
            txn_rows = cur.fetchall()
            transactions = []
            if txn_rows:
                txn_cols = [d[0] for d in cur.description]
                for row in txn_rows:
                    transactions.append(row if isinstance(row, dict) else dict(zip(txn_cols, row)))

            cur.execute("""
                SELECT t.accession_number, t.date as raw_tx_date, t.due_date as raw_due_date,
                       COALESCE(b.title, 'Unknown Book') as book_title, t.action_type
                FROM transactions t
                JOIN books b ON t.accession_number = b.accession_number
                WHERE t.student_number = %s 
                AND LOWER(t.action_type) IN ('borrow', 'lost') 
                AND t.returned_date IS NULL
            """, (student_number,))
            
            borrowed_rows = cur.fetchall()
            borrowed_books = []
            
            if borrowed_rows:
                b_cols = [d[0] for d in cur.description]
                for row in borrowed_rows:
                    item = row if isinstance(row, dict) else dict(zip(b_cols, row))
                    
                    # Formatting logic in Python is safer
                    tx_date = item.get('raw_tx_date')
                    due_date = item.get('raw_due_date')
                    
                    item['tx_date'] = tx_date.strftime('%b %d, %Y') if hasattr(tx_date, 'strftime') else str(tx_date or '-')
                    item['due_date'] = due_date.strftime('%b %d, %Y') if hasattr(due_date, 'strftime') else str(due_date or '-')
                    item['action_type'] = str(item.get('action_type', 'borrow')).lower() # Add action_type to dict
                    
                    borrowed_books.append(item)

            # 3. CALCULATE TOTAL PENALTY (Preserved Logic)
            total_penalty = 0.0
            now = datetime.now()
            RATE = 5.00
            GRACE_MINS = 15

            for row in transactions:
                try:
                    if row['action_type'] == 'borrow' and row['is_penalty_paid'] == 0 and row['due_date']:
                        d_due = row['due_date']
                        d_ret = row['returned_date']
                        if isinstance(d_due, str): d_due = datetime.strptime(d_due, '%Y-%m-%d %H:%M:%S')
                        if d_ret and isinstance(d_ret, str): d_ret = datetime.strptime(d_ret, '%Y-%m-%d %H:%M:%S')
                        ref_date = d_ret if d_ret else now
                        if ref_date > d_due:
                            diff = ref_date - d_due
                            if (diff.total_seconds() / 60) > GRACE_MINS:
                                total_penalty += math.ceil(diff.total_seconds() / 3600) * RATE
                except: pass 

        # --- TEMPLATE SELECTION ---
        user_type = student.get('user_type', 'Student')
        is_dashboard = (session.get('role') == 'student')
        
        if is_dashboard:
            if user_type == 'Faculty': template = 'faculty_dashboard.html'
            elif user_type == 'Staff': template = 'staff_dashboard.html'
            else: template = 'student_dashboard.html'
        else:
            if user_type == 'Faculty': template = 'faculty_details.html'
            elif user_type == 'Staff': template = 'staff_details.html'
            else: template = 'student_details.html'
        
        return render_template(template, 
                               student=student, 
                               transactions=transactions, 
                               borrowed_books=borrowed_books,
                               total_penalty=total_penalty)
    finally:
        conn.close()

@app.route('/api/student/<student_number>')
def api_student(student_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM students WHERE student_number=%s", (student_number,))
            student = cur.fetchone()
            if not student: return jsonify({'error': 'Student not found'}), 404
            return jsonify(student)
    finally:
        conn.close()

# ========================================================
# ROUTES: TRANSACTIONS
# ========================================================

@app.route('/transaction')
@staff_required
def transaction_page():
    return render_template('transaction.html')

@app.route('/transaction/create', methods=['POST'])
@staff_required
def transaction_create():
    data = request.get_json()
    
    s_num = data.get('student_number')
    acc_nums = data.get('accession_numbers') or [data.get('accession_number')]
    
    # ✅ FIX 1: FORCE LOWERCASE ACTION (Fixes 'Borrow' vs 'borrow' bug)
    action = data.get('action_type', '').lower()
    
    form_due_date = data.get('due_date')
    note = data.get('note')
    resolution_type = data.get('resolution_type')

    if not s_num or not acc_nums or not action:
        return jsonify({'error': 'Missing fields'}), 400

    # =========================================================
    # ✅ SECURITY CHECK: ANOMALY & POLICY ENFORCEMENT
    # =========================================================
    if action == 'borrow':
        # ✅ FIX 2: PASS NUMBER OF BOOKS (Fixes Batch Loophole)
        # If I have 1 book and try to borrow 2, this will calculate 1+2=3 and BLOCK it.
        incoming_count = len(acc_nums)
        allowed, message = enforce_policy(s_num, incoming_count)
        
        if not allowed:
            return jsonify({'error': message}), 403
    # =========================================================

    conn = get_db_conn()
    processed_ids = []
    errors = []

    try:
        with conn.cursor() as cur:
            # Fetch Student Info
            cur.execute("SELECT contact, student_name FROM students WHERE student_number=%s", (s_num,))
            stu = cur.fetchone()
            if not stu: return jsonify({'error': 'Student not found'}), 404

            if isinstance(stu, dict):
                stu_email = stu['contact']
                stu_name = stu['student_name']
            else:
                stu_email = stu[0]
                stu_name = stu[1]

            for acc in acc_nums:
                cur.execute("SELECT status, call_number, title FROM books WHERE accession_number=%s", (acc,))
                book = cur.fetchone()
                
                if not book: 
                    errors.append(f"Book {acc} not found")
                    continue

                if isinstance(book, dict):
                    current_status = book['status']
                    title = book['title']
                    call_no = book['call_number']
                else:
                    current_status = book[0]
                    call_no = book[1]
                    title = book[2]

                new_status = current_status
                final_due_date = None 
                paid_status = 0 

                # --- 1. DETERMINE STATUS & DATES ---
                if action == 'borrow':
                    if current_status != 'Available':
                        errors.append(f"'{title}' is {current_status}")
                        continue
                    new_status = 'Borrowed'
                    final_due_date = form_due_date 
                
                elif action == 'return':
                    if current_status == 'Available':
                        errors.append(f"'{title}' is already available")
                        continue
                    new_status = 'Available'
                    
                    # Find the open transaction to close
                    cur.execute("""
                        SELECT due_date, is_penalty_paid FROM transactions 
                        WHERE accession_number=%s AND LOWER(action_type)='borrow' AND returned_date IS NULL 
                        ORDER BY date DESC LIMIT 1
                    """, (acc,))
                    active = cur.fetchone()
                    if active: 
                        if isinstance(active, dict):
                            final_due_date = active['due_date']
                            paid_status = active['is_penalty_paid']
                        else:
                            final_due_date = active[0]
                            paid_status = active[1]

                elif action == 'lost':
                    new_status = 'Lost'
                    cur.execute("""
                        SELECT due_date, is_penalty_paid FROM transactions 
                        WHERE accession_number=%s AND LOWER(action_type)='borrow' AND returned_date IS NULL 
                        ORDER BY date DESC LIMIT 1
                    """, (acc,))
                    active = cur.fetchone()
                    if active: 
                        if isinstance(active, dict):
                            final_due_date = active['due_date']
                            paid_status = active['is_penalty_paid']
                        else:
                            final_due_date = active[0]
                            paid_status = active[1]

                # --- 2. EXECUTE DB UPDATES ---
                tx_id = str(uuid.uuid4())[:12]
                cur.execute("""
                    INSERT INTO transactions 
                    (tx_id, student_number, accession_number, call_number, action_type, date, due_date, returned_date, note, is_penalty_paid)
                    VALUES (%s, %s, %s, %s, %s, NOW(), %s, %s, %s, %s)
                """, (tx_id, s_num, acc, call_no, action, final_due_date, (None if action != 'return' else datetime.now()), note, paid_status))

                cur.execute("UPDATE books SET status=%s WHERE accession_number=%s", (new_status, acc))
                
                # Close records logic
                if action in ['return', 'lost']:
                    cur.execute("UPDATE transactions SET returned_date=NOW() WHERE accession_number=%s AND LOWER(action_type)='borrow' AND returned_date IS NULL", (acc,))
                    
                    if action == 'return':
                        cur.execute("UPDATE transactions SET returned_date=NOW() WHERE accession_number=%s AND LOWER(action_type)='lost' AND returned_date IS NULL", (acc,))
                
                # Handle Lost Resolution Table
                if action == 'lost':
                    final_res_type = resolution_type if resolution_type else 'same_book'
                    cur.execute("""
                        INSERT INTO lost_book_resolutions (tx_id, student_number, accession_number, resolution_type)
                        VALUES (%s, %s, %s, %s)
                    """, (tx_id, s_num, acc, final_res_type))

                processed_ids.append(tx_id)

                # --- 3. SEND EMAIL (Brief version for speed) ---
                if stu_email:
                    subject = f"Library Update: {title}"
                    body = f"<p>Transaction processed for <b>{title}</b> ({action}).</p>"
                    _send_email(stu_email, subject, body)

            conn.commit()
            
            if not processed_ids and errors:
                return jsonify({'error': " | ".join(errors)}), 400
            
            return jsonify({'ok': True, 'tx_ids': processed_ids, 'errors': errors})

    except Exception as e:
        print(f"Transaction Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()




@app.route('/students/unflag/<string:student_number>', methods=['POST'])
@login_required
def unflag_student(student_number):
    # Only Admins/Librarians can unflag
    if session.get('role') not in ['admin', 'librarian']:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Set is_flagged to 0
            cur.execute("UPDATE students SET is_flagged = 0 WHERE student_number = %s", (student_number,))
            conn.commit()
            # Log the unflagging
            cur.execute("INSERT INTO anomaly_logs (student_number, action, reason) VALUES (%s, 'MANUAL UNFLAG', 'Admin restored access')", (student_number,))
            conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        conn.close()





@app.route('/api/transactions')
@staff_required
def api_transactions():
    s_num = request.args.get('student_number')
    limit = int(request.args.get('limit', 500))
    
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Fetch Data
            sql = """
                SELECT t.tx_id, t.student_number, t.accession_number, t.action_type, 
                       t.date, t.due_date, t.returned_date, t.note, t.is_penalty_paid,
                       COALESCE(b.title, 'Unknown') as book_title 
                FROM transactions t 
                LEFT JOIN books b ON t.accession_number=b.accession_number
            """
            params = []
            if s_num:
                sql += " WHERE t.student_number=%s ORDER BY t.date DESC"
                params.append(s_num)
            else:
                sql += " ORDER BY t.date DESC LIMIT %s"
                params.append(limit)
                
            cur.execute(sql, tuple(params))
            raw_rows = cur.fetchall()
            
            # 2. Process Rows & Calculate Penalty Server-Side
            rows = []
            
            # Manual Dict Conversion
            columns = [col[0] for col in cur.description]
            
            # Settings
            now = datetime.now()
            RATE = 5.00
            GRACE_MINS = 15

            def format_date(d):
                if not d: return None
                if isinstance(d, str): return d
                try: return d.strftime('%Y-%m-%d %H:%M:%S') # Standard format for JS
                except: return str(d)

            for raw in raw_rows:
                # Handle tuple vs dict
                if isinstance(raw, dict): r = raw
                else: r = dict(zip(columns, raw))
                
                # --- SERVER-SIDE PENALTY CALCULATION ---
                current_penalty = 0.0
                
                # Only calculate if: Borrowed, Not Paid, Has Due Date
                if r['action_type'] == 'borrow' and r['is_penalty_paid'] == 0 and r['due_date']:
                    try:
                        d_due = r['due_date']
                        d_ret = r['returned_date']
                        
                        # Ensure objects
                        if isinstance(d_due, str): d_due = datetime.strptime(d_due, '%Y-%m-%d %H:%M:%S')
                        if d_ret and isinstance(d_ret, str): d_ret = datetime.strptime(d_ret, '%Y-%m-%d %H:%M:%S')

                        # Use return date if returned, else use NOW
                        ref_date = d_ret if d_ret else now

                        if ref_date > d_due:
                            diff = ref_date - d_due
                            minutes_late = diff.total_seconds() / 60
                            
                            if minutes_late > GRACE_MINS:
                                hours_late = diff.total_seconds() / 3600
                                current_penalty = math.ceil(hours_late) * RATE
                    except:
                        pass # Date error, skip penalty
                
                # Add the calculated penalty to the row data sent to frontend
                r['current_penalty'] = current_penalty
                
                # Format dates for JSON
                r['date'] = format_date(r['date'])
                r['due_date'] = format_date(r['due_date'])
                r['returned_date'] = format_date(r['returned_date'])
                
                rows.append(r)

            return jsonify({'rows': rows})
    finally: conn.close()

# ========================================================
# ROUTES: PAYMENTS & REPORTS
# ========================================================

@app.route('/payment')
@staff_required
def payment_page():
    return render_template('payment.html')

@app.route('/api/pay', methods=['POST'])
def api_pay():
    if session.get('role') != 'admin': return "Unauthorized", 403
    data = request.get_json()
    student_number = data.get('student_number')
    amount = data.get('amount')
    
    if not student_number or not amount:
        return jsonify({'error': 'Missing data'}), 400

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO payments (student_number, amount, payment_date)
                VALUES (%s, %s, NOW())
            """, (student_number, amount))
            
            cur.execute("""
                UPDATE transactions 
                SET is_penalty_paid = 1 
                WHERE student_number = %s AND is_penalty_paid = 0
            """, (student_number,))
            
            cur.execute("SELECT contact, student_name FROM students WHERE student_number=%s", (student_number,))
            stu = cur.fetchone()
            
            conn.commit()
            
            if stu and stu['contact']:
                subject = "Library Payment Receipt"
                html_body = f"""
                <div style="font-family: sans-serif; padding: 20px; border: 1px solid #ddd;">
                    <h2 style="color: #22c55e;">Payment Received</h2>
                    <p>Hi {stu['student_name']},</p>
                    <p>We have received a payment of <b>₱{amount}</b> for your library penalties.</p>
                    <p>Your account is now cleared.</p>
                    <p>Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
                </div>
                """
                _send_email(stu['contact'], subject, html_body, f"Payment of {amount} received.")

            return jsonify({'success': True})
    except Exception as e:
        print(e)
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/api/payments_history')
def api_payments_history():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT p.payment_id, 
                       p.student_number, 
                       s.student_name, 
                       p.amount, 
                       p.payment_date
                FROM payments p
                LEFT JOIN students s ON p.student_number = s.student_number
                ORDER BY p.payment_date DESC
            """)
            rows = cur.fetchall()
            
            final_data = []
            for r in rows:
                raw_date = r.get('payment_date')
                date_str = "-"
                if raw_date:
                    if hasattr(raw_date, 'strftime'):
                        date_str = raw_date.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        date_str = str(raw_date)

                final_data.append({
                    'payment_id': r['payment_id'],
                    'student_number': r['student_number'],
                    'student_name': r['student_name'],
                    'amount': r['amount'],
                    'date': date_str
                })

            return jsonify({'data': final_data})
    finally:
        conn.close()

# ========================================================
# UPDATE THIS FUNCTION IN YOUR app.py
# ========================================================

# ========================================================
# UPDATE THIS FUNCTION IN YOUR app.py
# ========================================================

# In app.py - Find reports_transactions and replace it:

@app.route('/reports/transactions')
@staff_required
def reports_transactions():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT 
                    t.tx_id, 
                    t.student_number, 
                    t.accession_number, 
                    COALESCE(s.student_name, 'Unknown Student') as student_name,
                    COALESCE(
                        b.title, 
                        CASE 
                            WHEN t.note LIKE '%Original: %' THEN SUBSTRING_INDEX(t.note, 'Original: ', -1)
                            ELSE CONCAT('Deleted Book (', t.accession_number, ')') 
                        END
                    ) as book_title,
                    t.action_type, 
                    t.date, 
                    t.due_date, 
                    t.returned_date, 
                    t.note,
                    b.status as book_status 
                FROM transactions t
                LEFT JOIN books b ON t.accession_number = b.accession_number
                LEFT JOIN students s ON t.student_number = s.student_number
                ORDER BY t.date DESC, t.id DESC
            """)
            
            raw_rows = cur.fetchall()
            rows = []
            now = datetime.now()

            def format_date(d):
                if not d: return None
                if isinstance(d, str): return d
                try: return d.strftime('%Y-%m-%d %I:%M %p')
                except: return str(d)

            for raw in raw_rows:
                if isinstance(raw, (list, tuple)):
                    r = {
                        'tx_id': raw[0],
                        'student_number': raw[1] if raw[1] else "N/A",
                        'accession_number': raw[2] if raw[2] else "-",
                        'student_name': raw[3],
                        'book_title': raw[4],
                        'action_type': raw[5],
                        'date': raw[6],
                        'due_date': raw[7],
                        'returned_date': raw[8],
                        'note': raw[9],
                        'book_status': raw[10] if len(raw) > 10 else None
                    }
                else:
                    r = raw.copy()
                    if not r.get('student_number'): r['student_number'] = "N/A"
                    if not r.get('accession_number'): r['accession_number'] = "-"

                act = str(r.get('action_type', '')).lower()
                is_overdue = False 

                if r['due_date']:
                    try:
                        check_date = r['due_date']
                        if isinstance(check_date, str):
                            check_date = datetime.strptime(check_date, '%Y-%m-%d %H:%M:%S')
                        if check_date < now:
                            is_overdue = True
                    except: pass

                # --- SEPARATE DISPLAY FROM SEARCH TAGS ---
                if act == 'lost':
                    category = "Lost Book" # VISUAL: Always stays Lost
                    if r['returned_date'] is None and r.get('book_status') == 'Lost':
                        search_tags = "Lost Book"
                    else:
                        search_tags = "Historical" # FILTER: Hide from Active Records

                elif act == 'borrow':
                    category = "Borrowed Book" # VISUAL: Always stays Borrowed
                    if r['returned_date'] is None:
                        search_tags = "Borrowed Book"
                        if is_overdue:
                            search_tags += " Overdue Book"
                    else:
                        search_tags = "Historical" # FILTER: Hide from Active Records

                elif act == 'return':
                    note_str = str(r.get('note', '')).lower()
                    
                    # 1. OPTION 2 (Similar Book / Deleted)
                    if "deleted" in note_str or "original:" in note_str or "similar" in note_str:
                        category = "Replaced"
                        search_tags = "ReplacedItem"
                        
                    # 2. OPTION 1 (Exact Replacement for a Lost Book)
                    elif "resolved lost book" in note_str or "resolved" in note_str:
                        category = "Resolved & Returned"
                        search_tags = "ReturnedItem"
                        
                    # 3. NORMAL RETURN (Standard borrow and return)
                    else:
                        category = "Returned"
                        search_tags = "ReturnedItem"
                        
                else:
                    category = act
                    search_tags = act

                r['category'] = category
                r['search_tags'] = search_tags 
                
                # --- FORMAT DATES ---
                r['date'] = format_date(r['date'])
                r['returned_date'] = format_date(r['returned_date'])
                
                formatted_due = format_date(r['due_date'])
                
                # Prevent resolved items from flashing 'OVERDUE' in Master Log
                if is_overdue and formatted_due and r['returned_date'] is None:
                    r['due_date'] = f"<span style='color:#ef4444; font-weight:bold;'>{formatted_due} <br><span style='font-size:0.75em'>⚠️ OVERDUE</span></span>"
                else:
                    r['due_date'] = formatted_due if formatted_due else "—"
                
                rows.append(r)
            
            return render_template('report.html', rows=rows)
    finally: 
        conn.close()

@app.route('/scan')
def scan_page():
    return render_template('scan.html')

@app.route('/static/qrcodes/<filename>')
def serve_qr(filename):
    return send_from_directory(QR_FOLDER, filename)

@app.route('/api/book-status/<accession_number>')
def api_book_status(accession_number):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT s.student_name, s.student_number, s.contact, s.profile_pic, 
                       DATE_FORMAT(t.date, '%%b %%d, %%Y %%h:%%i %%p') as tx_date, 
                       DATE_FORMAT(t.due_date, '%%b %%d, %%Y %%h:%%i %%p') as due_date
                FROM transactions t
                JOIN students s ON t.student_number = s.student_number
                WHERE t.accession_number = %s
                ORDER BY t.date DESC
                LIMIT 1
            """, (accession_number,))
            
            row = cur.fetchone()
            if row:
                return jsonify(row)
            else:
                return jsonify({'error': 'No history found'}), 404
    finally:
        conn.close()
        
# ========================================================
# NEW: Real-Time Reports API (Data Source)
# ========================================================
@app.route('/api/reports/json')
@staff_required
def api_reports_json():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT t.tx_id, t.student_number, t.accession_number, s.student_name,
                       COALESCE(b.title, 'Deleted/Unknown Book') as book_title, 
                       t.action_type, t.date, t.due_date, t.returned_date, t.note
                FROM transactions t
                LEFT JOIN books b ON t.accession_number = b.accession_number
                LEFT JOIN students s ON t.student_number = s.student_number
                ORDER BY t.date DESC
            """)
            rows = cur.fetchall()

            data = []
            now = datetime.now()
            fmt = '%Y-%m-%d %I:%M %p'

            for r in rows:
                category = "Other"
                # --- LOGIC TO SEPARATE CATEGORIES (Lost, Overdue, Resolved) ---
                if r['action_type'] == 'lost':
                    category = "Lost Book"
                elif r['action_type'] == 'borrow':
                    if r['returned_date'] is None:
                        # Check Overdue
                        if r['due_date'] and r['due_date'] < now:
                            category = "Overdue Book"
                        else:
                            category = "Borrowed Book"
                    else:
                        category = "Resolved Book"
                elif r['action_type'] == 'return':
                    # STRICT SEPARATION: Resolved & Replace vs. Simple Resolved
                    if r['note'] and "Replacement" in r['note']:
                         category = "Resolved and Replace Book"
                    else:
                         category = "Resolved Book"

                r_date = r['date'].strftime(fmt) if r['date'] else ''
                display_date = ""

                # Determine display date based on category for the last column
                if category == 'Lost Book' and r['due_date']:
                    display_date = f"<span style='color:#ef4444'>Due: {r['due_date'].strftime(fmt)}</span>"
                elif category == 'Overdue Book' and r['due_date']:
                    display_date = f"<span style='color:#b91c1c;font-weight:bold'>Due: {r['due_date'].strftime(fmt)}</span>"
                elif category == 'Borrowed Book' and r['due_date']:
                    display_date = f"Due: {r['due_date'].strftime(fmt)}"
                elif r['returned_date']:
                    display_date = f"Ret: {r['returned_date'].strftime(fmt)}"
                else:
                    display_date = "—"

                data.append({
                    "tx_id": r['tx_id'],
                    "student_name": r['student_name'],
                    "student_number": r['student_number'],
                    "accession_number": r['accession_number'],
                    "book_title": r['book_title'],
                    "category": category,
                    "date": r_date,
                    "display_date": display_date
                })

            return jsonify({"data": data})
    finally:
        conn.close()


@app.route('/api/dept_borrows')
def api_dept_borrows():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT s.department, COUNT(t.tx_id) as borrow_count
                FROM transactions t
                JOIN students s ON t.student_number = s.student_number
                WHERE t.action_type = 'borrow'
                GROUP BY s.department
                ORDER BY borrow_count DESC
            """)
            data = cur.fetchall()

            labels = []
            counts = []

            for row in data:
                # 🛡️ BULLETPROOF FIX: Safely extract data whether it is a Dictionary OR a Tuple
                if isinstance(row, dict):
                    dept = row.get('department')
                    count = row.get('borrow_count', 0)
                else:
                    dept = row[0]
                    count = row[1]

                # If department is empty or null, label it 'Unknown'
                labels.append(dept if dept else 'Unknown')
                counts.append(count)

            return jsonify({'labels': labels, 'counts': counts})
            
    except Exception as e:
        # This will print the exact crash reason in your terminal if it ever fails again!
        print("🚨 DEPT BORROWS ERROR:", str(e)) 
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()


@app.route('/librarians/toggle_status/<int:id>/<action>', methods=['POST'])
def librarians_toggle_status(id, action):
    conn = get_db_conn()
    try:
        # 1. Determine the new status based on the button clicked
        new_status = 'Active' if action == 'activate' else 'Inactive'
        
        with conn.cursor() as cur:
            # 2. Use string formatting for the table/column (safe because we control 'new_status')
            # 3. Pass the ID securely as a tuple
            sql = f"UPDATE librarians SET `STATUS` = '{new_status}' WHERE `id` = %s"
            cur.execute(sql, (id,))
            
            # 4. Explicitly commit the transaction
            conn.commit()
            
        return jsonify({'success': True, 'message': f'Librarian marked as {new_status}'}), 200

    except Exception as e:
        print(f"❌ ERROR in librarians_toggle_status: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        conn.close()


@app.route('/backup/wipe', methods=['POST'])
@admin_required
def wipe_database():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # 1. Disable Foreign Key checks so we can delete tables that are linked together
            cur.execute("SET FOREIGN_KEY_CHECKS = 0")
            
            # 2. Truncate (Wipe) all data tables. 
            # Note: We intentionally DO NOT include 'librarians' so you don't lock yourself out!
            tables_to_wipe = [
                'students', 'books', 'transactions', 'payments', 
                'lost_book_resolutions', 'due_soon_notifications', 'anomaly_logs'
            ]
            
            for table in tables_to_wipe:
                cur.execute(f"TRUNCATE TABLE {table}")
                
            # 3. Turn Foreign Key checks back on
            cur.execute("SET FOREIGN_KEY_CHECKS = 1")
            conn.commit()

            # 4. Optional: Wipe out the generated QR code images too
            import glob
            qr_dir = os.path.join(app.static_folder, 'qrcodes')
            if os.path.exists(qr_dir):
                for file in glob.glob(os.path.join(qr_dir, '*.png')):
                    try:
                        os.remove(file)
                    except:
                        pass

        flash("System Factory Reset complete. All data has been wiped.", "success")
    except Exception as e:
        print(f"Wipe Error: {e}")
        flash(f"Critical Error during wipe: {str(e)}", "error")
    finally:
        conn.close()
        
    return redirect(url_for('backup_page'))

# ========================================================
#  AI-POWERED CHATBOT ENGINE (WITH RECOMMENDER)
# ========================================================
import google.generativeai as genai
import time
import random  # <--- Added for random suggestions

# ---------------------------------------------------------
# 🔑 CONFIGURATION
# ---------------------------------------------------------
GOOGLE_API_KEY = "AIzaSyCkwiPPpLqWf0PvbzklsBQySBA5zYNOFCA" # <--- MAKE SURE YOUR KEY IS HERE
genai.configure(api_key=GOOGLE_API_KEY)

valid_model = None 

# Run setup to find model (Same as before)
def setup_ai_model():
    global valid_model
    try:
        for m in genai.list_models():
            if 'generateContent' in m.supported_generation_methods and 'gemini' in m.name:
                valid_model = m.name
                print(f"✅ AI Connected: Using '{valid_model}'")
                return
    except: pass
setup_ai_model()

def get_ai_response(user_text):
    # 1. CLEANING
    clean_text = re.sub(r'[^\w\s-]', '', user_text.lower().strip())
    
    # 2. IMMEDIATE CONVERSATIONAL HANDLERS (No DB needed)
    # If user says just "hi", "hello", "thanks", etc.
    greetings = {"hi", "hello", "hey", "greetings", "yo", "good morning", "good afternoon", "good evening"}
    gratitude = {"thanks", "thank you", "thx", "cool", "okay", "ok", "great"}
    
    if clean_text in greetings:
        return "👋 <b>Hello!</b> I am your Library Assistant.<br>I can help you find books, check availability, or give recommendations.<br><br>Try asking: <i>'Recommend books about Python'</i>"
    
    if clean_text in gratitude:
        return "You're welcome! Let me know if you need anything else. 📚"

    context_results = []
    
    # 3. KEYWORD EXTRACTION
    # Added common conversational filler words to this list so they don't trigger searches
    stop_words = {
        "is", "the", "a", "an", "do", "you", "have", "any", "book", "books", 
        "about", "on", "in", "of", "available", "library", "check", "find", 
        "search", "can", "please", "recommend", "suggest", "me", "something", 
        "good", "list", "all", "author", "written", "by", "name", "titled", 
        "with", "accession", "number", "id", "copy", "copies", "are", "there",
        "hi", "hello", "hey", "thanks", "thank", "what", "where", "when", "who", "how"
    }
    
    raw_words = clean_text.split()
    # Only search for words that are NOT stop words and are meaningful (len > 1)
    keywords = [w for w in raw_words if w not in stop_words and len(w) > 1]
    
    # Regex for "Recommend about X"
    topic_match = re.search(r'(?:recommend|suggest)\s+(?:about|on|books\s+about)\s+(.+)', clean_text)
    
    # General "Recommend me something" (Random)
    is_general_recommendation = any(w in clean_text for w in ['recommend', 'suggest', 'best', 'good']) and not topic_match

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # A. STATIC INFO
            if any(w in clean_text for w in ["hour", "open", "schedule", "time", "closing"]):
                return "🕒 <b>Library Hours:</b><br>Monday - Friday: 8:00 AM - 5:00 PM<br>(Closed Weekends)"
            
            # =================================================================
            # ✅ SCENARIO 1: SPECIFIC TOPIC ("Recommend about Code")
            # =================================================================
            if topic_match:
                topic = topic_match.group(1).strip()
                # Search TITLE for the topic
                cur.execute("SELECT title, author, status, accession_number FROM books WHERE title LIKE %s LIMIT 10", (f"%{topic}%",))
                rows = cur.fetchall()
                
                if rows:
                    context_results.append(f"Here are the top books about <b>'{topic}'</b>:")
                    for r in rows:
                        t = r['title'] if isinstance(r, dict) else r[0]
                        a = r['author'] if isinstance(r, dict) else r[1]
                        s = r['status'] if isinstance(r, dict) else r[2]
                        acc = r['accession_number'] if isinstance(r, dict) else r[3]
                        icon = "🟢" if s == 'Available' else "🔴"
                        context_results.append(f"<li>{icon} <b>{t}</b> (ID: {acc}) by {a}</li>")
                else:
                    # Don't fail silently, tell the user specific topic wasn't found
                    return f"🔎 I looked for books about <b>'{topic}'</b> but didn't find any titles matching that specific word."

            # =================================================================
            # ✅ SCENARIO 2: SEARCH BY KEYWORDS (Title/Author/ID)
            # =================================================================
            elif keywords:
                conditions = []
                params = []
                for kw in keywords:
                    conditions.append("(title LIKE %s OR author LIKE %s OR accession_number LIKE %s)")
                    params.extend([f"%{kw}%", f"%{kw}%", f"%{kw}%"])
                
                if conditions:
                    sql_where = " AND ".join(conditions)
                    cur.execute(f"SELECT title, author, status, accession_number FROM books WHERE {sql_where} LIMIT 10", tuple(params))
                    rows = cur.fetchall()
                    if rows:
                        context_results.append("Found these matches:")
                        for r in rows:
                            t = r['title'] if isinstance(r, dict) else r[0]
                            a = r['author'] if isinstance(r, dict) else r[1]
                            s = r['status'] if isinstance(r, dict) else r[2]
                            acc = r['accession_number'] if isinstance(r, dict) else r[3]
                            icon = "🟢" if s == 'Available' else "🔴"
                            context_results.append(f"<li>{icon} <b>{t}</b> (ID: {acc})</li>")

            # =================================================================
            # ✅ SCENARIO 3: RANDOM RECOMMENDATION ("Recommend me something")
            # =================================================================
            elif is_general_recommendation:
                cur.execute("SELECT title, author, status, accession_number FROM books WHERE status='Available' ORDER BY RAND() LIMIT 3")
                rows = cur.fetchall()
                if rows:
                    context_results.append("Here are 3 random picks from our collection:")
                    for r in rows:
                        t = r['title'] if isinstance(r, dict) else r[0]
                        a = r['author'] if isinstance(r, dict) else r[1]
                        acc = r['accession_number'] if isinstance(r, dict) else r[3]
                        context_results.append(f"<li>🎲 <b>{t}</b> (ID: {acc}) by {a}</li>")

    except Exception as e:
        print(f"DB Error: {e}")
    finally:
        conn.close()

    # 4. IF NO DB RESULTS & NO KEYWORDS -> CHAT MODE
    if not context_results:
        # If we reached here, the user said something conversational that wasn't a greeting
        # e.g., "I am sad" or "What is the meaning of life?"
        # We pass this to the AI with instructions NOT to invent books.
        
        prompt = f"""
        You are a helpful Library Assistant Chatbot.
        The user said: "{user_text}"
        
        We searched the library database but found no book matches.
        
        INSTRUCTIONS:
        - Respond conversationally to the user's input.
        - Do NOT invent or make up book titles.
        - If the user seems to want a book, ask them to be more specific (e.g., "Could you give me a title or Accession Number?").
        - Be friendly and brief.
        """
        try:
            if valid_model:
                model = genai.GenerativeModel(valid_model)
                response = model.generate_content(prompt)
                return response.text
        except: pass
        
        return " I'm not sure I understand. To search, try typing a <b>Title</b>, <b>Accession number</b>, or say <i>'Recommend about Science'</i>."

    # 5. GENERATE AI RESPONSE FOR DATABASE RESULTS
    # If we DID find database results, we ask AI to format them nicely
    db_context_str = "".join(context_results)
    
    prompt = f"""
    You are a Library Assistant.
    
    [USER INPUT]
    "{user_text}"
    
    [DATABASE RESULTS]
    <ul>
    {db_context_str}
    </ul>
    
    [INSTRUCTIONS]
    1. Present the books listed in [DATABASE RESULTS].
    2. Do NOT remove the HTML tags (<ul>, <li>, <b>).
    3. Be friendly.
    """

    try:
        if valid_model:
            model = genai.GenerativeModel(valid_model)
            response = model.generate_content(prompt)
            return response.text
        else:
            return "🤖 <ul style='padding-left:20px; margin-top:5px;'>" + db_context_str + "</ul>"
    except Exception as e:
        return "🤖 <ul style='padding-left:20px; margin-top:5px;'>" + db_context_str + "</ul>"

@app.route('/api/chat', methods=['POST'])
def chat_api():
    try:
        data = request.get_json()
        user_message = data.get('message', '')
        
        # Call the logic function you defined earlier
        bot_response = get_ai_response(user_message)
        
        return jsonify({'response': bot_response})
    except Exception as e:
        print(f"❌ API Error: {e}")
        return jsonify({'response': "⚠️ Server Error. Check terminal for details."}), 500


if __name__ == '__main__':
    # Database check (Keep your existing check here)
    try:
        test_conn = get_db_conn()
        print("✅ Database connection successful")
        test_conn.close()
    except Exception as e:
        print(f"❌ Database connection failed: {e}")

    # Function to open the browser
    def open_browser():
        webbrowser.open_new("http://127.0.0.1:5000")

    # Schedule the browser to open after 1 second
    Timer(1, open_browser).start()

    # IMPORTANT: debug=False is required for the executable to work properly

    app.run(debug=False, host='0.0.0.0', port=5000)


