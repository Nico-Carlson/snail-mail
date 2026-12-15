from flask import Flask, render_template, request, Response, redirect, url_for, send_from_directory
import os
import sqlite3
from datetime import datetime

app = Flask(__name__)
DB_NAME = 'subscriptions.db'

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

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        print("\n--- NEW FORM SUBMISSION ---", flush=True)

        # Check the honeypot field
        honeypot = request.form.get('site_url_99')
        if honeypot:
            print(f"❌ BLOCKED BY HONEYPOT: Field secretly contained '{honeypot}'", flush=True)
            return redirect(url_for('index'))

        # Retrieve data from the form
        first_name = request.form['first_name']
        last_name = request.form['last_name']
        contact = request.form['contact']
        address = request.form['address']
        monthly_reminder = 1 if request.form.get('monthly_reminder') else 0

        # 2. Check for spam keywords and URLs in the address field
        spam_keywords = ['http://', 'https://', 'seo', 'www.']
        address_lower = address.lower()
        if any(keyword in address_lower for keyword in spam_keywords):
            print(f"❌ BLOCKED BY SPAM FILTER: Address contained a banned word. Address: {address}")
            return redirect(url_for('index'))

        print("✅ SUCCESS: Submission passed all filters. Inserting into database...", flush=True)

        # Insert data into the database
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute('''INSERT INTO subscribers (first_name, last_name, contact, address, monthly_reminder) 
                     VALUES (?, ?, ?, ?, ?)''', (first_name, last_name, contact, address, monthly_reminder))
        conn.commit()
        conn.close()

        # Success message displayed after submission
        return """
        <div style="font-family: Arial, sans-serif; text-align: center; padding: 20px;">
            <h2 style="color: #4CAF50;">Thank You!</h2>
            <p>Please make sure to send $5 via Venmo to <strong>@ccarlson1197</strong>.</p>
        </div>
        """
    
    # Render the HTML form for GET requests
    return render_template('index.html')


def check_auth(username, password):
    """Check if a username/password combination is valid."""
    return username == 'ccarlson' and password == 'vikings1197!'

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