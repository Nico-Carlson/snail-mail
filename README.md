# Cait Makes

A Flask website for Caitlyn Carlson's art portfolio and monthly snail mail club. Visitors can browse artwork and sign up with their contact details and mailing address; the private dashboard manages subscribers and monthly payments.

## Requirements

- Python 3.10 or newer
- pip

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ADMIN_USERNAME="your-dashboard-username"
export ADMIN_PASSWORD="your-dashboard-password"
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). The SQLite database (`subscriptions.db`) is created in the working directory when the app is run directly. Keep the secret key and dashboard credentials private; configure the same `FLASK_SECRET_KEY` across all production workers. Dashboard access uses HTTP Basic Authentication.

## Signup abuse controls

The public signup checks a server-signed form token and minimum completion time, rejects a hidden honeypot, validates required fields and lengths, filters address-field URLs/spam terms, and limits each client address to five accepted attempts per hour. The rate limiter is process-local, so deployments with multiple workers or instances should enforce an additional shared limit at the hosting platform or proxy.

## Images and media

Artwork images below the fold are loaded lazily and decoded asynchronously; the hero image is prioritized for initial rendering. The page uses a single Google Fonts stylesheet and does not load the unused GSAP library. Original image and video assets are kept in `static/images/`.

## Tests

Run the focused signup tests with:

```bash
python -m unittest discover -s tests
```
