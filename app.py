from collections import defaultdict, deque
from threading import Lock
from time import time
import hmac
import os
import secrets
import sqlite3
from datetime import datetime
from itsdangerous import BadSignature, URLSafeTimedSerializer
from flask import Flask, render_template, request, Response, redirect, url_for, send_from_directory

app = Flask(__name__)
DB_NAME = 'subscriptions.db'
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY') or secrets.token_urlsafe(32)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD')
FORM_TOKEN_MAX_AGE = 2 * 60 * 60
FORM_MIN_AGE = 3
SUBMISSION_LIMIT = 5
SUBMISSION_WINDOW = 60 * 60

form_token_serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'], salt='signup-form')
submission_lock = Lock()
submission_attempts = defaultdict(deque)
used_form_tokens = {}

@app.after_request
def add_security_headers(response):
    """Ensures the application can be embedded inside Canva."""
    # Remove X-Frame-Options to prevent conflicts with older browsers
    if 'X-Frame-Options' in response.headers:
        del response.headers['X-Frame-Options']
    
    # Whitelist Canva domains for iFraming
    response.headers['Content-Security-Policy'] = "frame-ancestors 'self' http://192.168.0.174 https://*.canva.com https://*.canva.site;"
    
    return response

def init_db():
    """Initialize the SQLite database and create the table if it doesn't exist."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS subscribers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    contact TEXT NOT NULL,
                    address TEXT NOT NULL,
                    venmo_paid BOOLEAN DEFAULT 0,
                    monthly_reminder BOOLEAN DEFAULT 0,
                    person_done BOOLEAN DEFAULT 0,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )''')
    # Older databases may not have the new subscription column yet.
    c.execute("PRAGMA table_info(subscribers)")
    columns = {row[1] for row in c.fetchall()}
    if 'monthly_reminder' not in columns:
        c.execute("ALTER TABLE subscribers ADD COLUMN monthly_reminder BOOLEAN DEFAULT 0")
    if 'person_done' not in columns:
        c.execute("ALTER TABLE subscribers ADD COLUMN person_done BOOLEAN DEFAULT 0")
    conn.commit()
    conn.close()


@app.route('/favicon.ico')
def favicon():
    """Serve a favicon at the root so browsers requesting /favicon.ico get a file.
       Falls back to the PNG in static/images if an ICO isn't present."""
    static_img_dir = os.path.join(app.root_path, 'static', 'images')
    ico_path = os.path.join(static_img_dir, 'favicon.ico')
    if os.path.exists(ico_path):
        return send_from_directory(static_img_dir, 'favicon.ico')
    # fallback to the PNG we already use in the head
    return send_from_directory(static_img_dir, 'CaitMakesLogo.png')


def create_form_token():
    return form_token_serializer.dumps({
        'issued_at': int(time()),
        'nonce': secrets.token_urlsafe(16),
    })


def allow_submission(token, remote_addr):
    try:
        payload = form_token_serializer.loads(token, max_age=FORM_TOKEN_MAX_AGE)
    except BadSignature:
        return False, 'invalid'

    now = time()
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get('issued_at'), int)
        or not isinstance(payload.get('nonce'), str)
        or now - payload['issued_at'] < FORM_MIN_AGE
    ):
        return False, 'invalid'

    with submission_lock:
        expired_tokens = [
            nonce for nonce, timestamp in used_form_tokens.items()
            if now - timestamp > FORM_TOKEN_MAX_AGE
        ]
        for nonce in expired_tokens:
            del used_form_tokens[nonce]

        if payload['nonce'] in used_form_tokens:
            return False, 'invalid'
        used_form_tokens[payload['nonce']] = now

        attempts = submission_attempts[remote_addr]
        while attempts and now - attempts[0] > SUBMISSION_WINDOW:
            attempts.popleft()
        if len(attempts) >= SUBMISSION_LIMIT:
            return False, 'rate_limited'

        attempts.append(now)
    return True, None


def signup_error(message, status):
    return render_template(
        'index.html',
        form_token=create_form_token(),
        form_error=message,
    ), status


@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        if request.form.get('site_url_99', '').strip():
            return '', 204

        token = request.form.get('form_token', '')
        allowed, reason = allow_submission(token, request.remote_addr or 'unknown')
        if not allowed:
            if reason == 'rate_limited':
                return signup_error('Too many signup attempts. Please try again later.', 429)
            return signup_error('Please reload the page and submit the form again.', 400)

        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        contact = request.form.get('contact', '').strip()
        address = request.form.get('address', '').strip()
        field_limits = {
            'first_name': 100,
            'last_name': 100,
            'contact': 254,
            'address': 1000,
        }
        fields = {
            'first_name': first_name,
            'last_name': last_name,
            'contact': contact,
            'address': address,
        }
        if any(not value or len(value) > field_limits[name] for name, value in fields.items()):
            return signup_error('Please complete each field using the allowed length.', 400)

        monthly_reminder = 1 if request.form.get('monthly_reminder') else 0

        spam_keywords = ['http://', 'https://', 'seo', 'www.']
        address_lower = address.lower()
        if any(keyword in address_lower for keyword in spam_keywords):
            return '', 204

        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute('''INSERT INTO subscribers (first_name, last_name, contact, address, monthly_reminder) 
                     VALUES (?, ?, ?, ?, ?)''', (first_name, last_name, contact, address, monthly_reminder))
        conn.commit()
        conn.close()

        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return '', 204
        return render_template('index.html', signup_success=True, form_token=create_form_token())
    
    return render_template('index.html', form_token=create_form_token())


def check_auth(username, password):
    """Check credentials configured through the environment."""
    return bool(
        ADMIN_USERNAME
        and ADMIN_PASSWORD
        and username
        and password
        and hmac.compare_digest(username, ADMIN_USERNAME)
        and hmac.compare_digest(password, ADMIN_PASSWORD)
    )

def authenticate():
    """Sends a 401 response that enables basic auth"""
    return Response(
    'Could not verify your access level for that URL.\n'
    'You have to login with proper credentials', 401,
    {'WWW-Authenticate': 'Basic realm="Login Required"'})

@app.route('/dashboard')
def dashboard():
    """Route to display the database entries, filtered by month."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row 
    c = conn.cursor()

    # --- AUTO-ROLLOVER LOGIC ---
    # Get the current local month and exact time
    now = datetime.now()
    current_month_str = now.strftime('%Y-%m')
    current_timestamp = now.strftime('%Y-%m-%d %H:%M:%S')

    # 1. Find the absolute most recent record for every subscriber, 
    #    and keep only the ones where 'monthly_reminder' is still checked.
    c.execute('''
        SELECT * FROM subscribers 
        WHERE id IN (
            SELECT MAX(id) FROM subscribers GROUP BY contact
        ) AND monthly_reminder = 1
    ''')
    recurring_subs = c.fetchall()

    for sub in recurring_subs:
        # 2. Check if they already have a record generated for the current month
        c.execute('''
            SELECT 1 FROM subscribers 
            WHERE contact = ? AND strftime('%Y-%m', timestamp) = ?
        ''', (sub['contact'], current_month_str))

        if not c.fetchone():
            # 3. If no record exists this month, insert a fresh, unpaid entry
            c.execute('''
                INSERT INTO subscribers (first_name, last_name, contact, address, venmo_paid, monthly_reminder, timestamp)
                VALUES (?, ?, ?, ?, 0, 1, ?)
            ''', (sub['first_name'], sub['last_name'], sub['contact'], sub['address'], current_timestamp))

    conn.commit()
    # ---------------------------

    # 1. Get a list of all unique months that exist in the database (Format: YYYY-MM)
    c.execute("SELECT DISTINCT strftime('%Y-%m', timestamp) as month_val FROM subscribers ORDER BY month_val DESC")
    raw_months = [row['month_val'] for row in c.fetchall() if row['month_val']]

    # Format the months for the dropdown (e.g., convert "2026-06" to "June 2026")
    display_months = []
    for rm in raw_months:
        formatted_name = datetime.strptime(rm, '%Y-%m').strftime('%B %Y')
        display_months.append({'value': rm, 'label': formatted_name})

    # 2. Check if a specific month was selected from the dropdown. 
    # If not, default to the most recent month.
    selected_month = request.args.get('month')
    if not selected_month and raw_months:
        selected_month = raw_months[0]

    # 3. Fetch only the subscribers for the selected month
    if selected_month:
        c.execute("SELECT * FROM subscribers WHERE strftime('%Y-%m', timestamp) = ? ORDER BY timestamp DESC", (selected_month,))
    else:
        # Fallback if the database is entirely empty
        c.execute("SELECT * FROM subscribers ORDER BY timestamp DESC")
        
    subscribers = c.fetchall()
    conn.close()

    # Pass the month data to the HTML template
    return render_template('dashboard.html', 
                           subscribers=subscribers, 
                           months=display_months, 
                           selected_month=selected_month)

@app.route('/delete/<int:id>', methods=['POST'])
def delete(id):
    """Deletes a subscriber from the database."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("DELETE FROM subscribers WHERE id=?", (id,))
    conn.commit()
    conn.close()
    
    return redirect(url_for('dashboard'))

@app.route('/edit/<int:id>', methods=['GET', 'POST'])
def edit(id):
    """Displays the edit form and handles the update."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # If she submitted the edit form, update the database
    if request.method == 'POST':
        first_name = request.form['first_name']
        last_name = request.form['last_name']
        contact = request.form['contact']
        address = request.form['address']
        # If the checkbox is checked, it sends 'on', otherwise it sends nothing
        venmo_paid = 1 if request.form.get('venmo_paid') else 0
        
        c.execute('''UPDATE subscribers 
                     SET first_name=?, last_name=?, contact=?, address=?, venmo_paid=?
                     WHERE id=?''', 
                  (first_name, last_name, contact, address, venmo_paid, id))
        conn.commit()
        conn.close()
        
        return redirect(url_for('dashboard'))
        
    # If she just clicked "Edit", grab the user's current data to fill the form
    c.execute("SELECT * FROM subscribers WHERE id=?", (id,))
    subscriber = c.fetchone()
    conn.close()
    
    return render_template('edit.html', sub=subscriber)

@app.route('/toggle_paid/<int:id>', methods=['POST'])
def toggle_paid(id):
    """Flips the venmo_paid status between 0 and 1."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    # Get current status, flip it, and save it
    c.execute("SELECT venmo_paid FROM subscribers WHERE id=?", (id,))
    current_status = c.fetchone()[0]
    new_status = 0 if current_status == 1 else 1
    
    c.execute("UPDATE subscribers SET venmo_paid=? WHERE id=?", (new_status, id))
    conn.commit()
    conn.close()
    
    return redirect(url_for('dashboard'))

@app.route('/toggle_reminder/<int:id>', methods=['POST'])
def toggle_reminder(id):
    """Flips the monthly_reminder status between 0 and 1."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    # Get current status, flip it, and save it
    c.execute("SELECT monthly_reminder FROM subscribers WHERE id=?", (id,))
    current_status = c.fetchone()[0]
    new_status = 0 if current_status == 1 else 1
    
    c.execute("UPDATE subscribers SET monthly_reminder=? WHERE id=?", (new_status, id))
    conn.commit()
    conn.close()
    
    return redirect(url_for('dashboard'))

@app.route('/toggle_done/<int:id>', methods=['POST'])
def toggle_done(id):
    """Flips the person_done status between 0 and 1."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return authenticate()
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    # Get current status, flip it, and save it
    c.execute("SELECT person_done FROM subscribers WHERE id=?", (id,))
    current_status = c.fetchone()[0]
    new_status = 0 if current_status == 1 else 1
    
    c.execute("UPDATE subscribers SET person_done=? WHERE id=?", (new_status, id))
    conn.commit()
    conn.close()
    
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    init_db()
    # Host on 0.0.0.0 to make it accessible across your local network
    app.run(host='0.0.0.0', port=5000)